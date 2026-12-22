package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/securemyvps/securemyvps/pkg/backup"
	"github.com/securemyvps/securemyvps/pkg/shell"
	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

const dockerGuardManifestPath = facts.DockerGuardPath

type guardManifest struct {
	Version           int   `json:"version"`
	WebCloudflareOnly bool  `json:"web_cloudflare_only"`
	DropPorts         []int `json:"drop_ports"`
}

// ApplyDockerUserGuard installs DOCKER-USER rules for Cloudflare-only web and drops on other public publishes.
func ApplyDockerUserGuard(ctx context.Context, r shell.Runner, sess *backup.Session, collected facts.Facts) error {
	if _, err := r.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables not available")
	}
	if !collected.Docker.Present || !collected.Docker.Readable {
		return fmt.Errorf("docker state not readable")
	}

	webPorts := map[int]bool{80: true, 443: true}
	dropPorts := map[int]bool{}
	for _, c := range collected.Docker.Containers {
		if !c.Running {
			continue
		}
		for _, p := range c.Ports {
			if p.Scope != "public" || p.Proto != "tcp" {
				continue
			}
			if webPorts[p.HostPort] {
				continue
			}
			dropPorts[p.HostPort] = true
		}
	}
	var dropList []int
	for port := range dropPorts {
		dropList = append(dropList, port)
	}
	sort.Ints(dropList)

	if err := sess.Capture(dockerGuardManifestPath); err != nil {
		// first run may not exist
	}

	if err := ensureDockerUserChain(ctx, r, "iptables"); err != nil {
		return err
	}
	if err := ensureDockerUserChain(ctx, r, "ip6tables"); err != nil {
		return err
	}

	commentMark := "securemyvps-guard"
	if err := wipeSecuremyvpsRules(ctx, r, "iptables", commentMark); err != nil {
		return err
	}
	if err := wipeSecuremyvpsRules(ctx, r, "ip6tables", commentMark); err != nil {
		return err
	}

	if err := insertReturn(ctx, r, "iptables", commentMark+"-ct", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"); err != nil {
		return err
	}
	if err := insertReturn(ctx, r, "ip6tables", commentMark+"-ct", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "RETURN"); err != nil {
		return err
	}

	for _, cidr := range checks.CloudflareCIDRStrings() {
		family := "iptables"
		if strings.Contains(cidr, ":") {
			family = "ip6tables"
		}
		if err := insertReturn(ctx, r, family, commentMark+"-cf-"+sanitizeComment(cidr),
			"-p", "tcp", "-m", "multiport", "--dports", "80,443", "-s", cidr, "-j", "RETURN"); err != nil {
			return err
		}
	}
	if err := insertReturn(ctx, r, "iptables", commentMark+"-web-drop", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "DROP"); err != nil {
		return err
	}
	if err := insertReturn(ctx, r, "ip6tables", commentMark+"-web-drop", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "DROP"); err != nil {
		return err
	}

	for _, port := range dropList {
		tag := fmt.Sprintf("%s-tcp-%d", commentMark, port)
		if err := insertReturn(ctx, r, "iptables", tag, "-p", "tcp", "--dport", fmt.Sprintf("%d", port), "-j", "DROP"); err != nil {
			return err
		}
		if err := insertReturn(ctx, r, "ip6tables", tag, "-p", "tcp", "--dport", fmt.Sprintf("%d", port), "-j", "DROP"); err != nil {
			return err
		}
	}

	manifest := guardManifest{
		Version:           1,
		WebCloudflareOnly: true,
		DropPorts:         dropList,
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := shell.WriteRoot(dockerGuardManifestPath, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return sess.Capture(dockerGuardManifestPath)
}

func ensureDockerUserChain(ctx context.Context, r shell.Runner, bin string) error {
	_, _, err := r.Run(ctx, bin, "-n", "-L", "DOCKER-USER")
	if err == nil {
		return nil
	}
	_, stderr, err := r.Run(ctx, bin, "-N", "DOCKER-USER")
	if err != nil {
		return fmt.Errorf("%s -N DOCKER-USER: %v: %s", bin, err, stderr)
	}
	return nil
}

func wipeSecuremyvpsRules(ctx context.Context, r shell.Runner, bin, mark string) error {
	for i := 0; i < 64; i++ {
		out, _, err := r.Run(ctx, bin, "-S", "DOCKER-USER")
		if err != nil {
			return err
		}
		var targetLine string
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, mark) {
				targetLine = strings.TrimSpace(line)
				break
			}
		}
		if targetLine == "" {
			return nil
		}
		fields := strings.Fields(targetLine)
		if len(fields) < 3 {
			return fmt.Errorf("unexpected iptables line: %q", targetLine)
		}
		args := append([]string{"-D", "DOCKER-USER"}, fields[2:]...)
		_, stderr, err := r.Run(ctx, bin, args...)
		if err != nil {
			return fmt.Errorf("%s -D: %v: %s", bin, err, stderr)
		}
	}
	return fmt.Errorf("exceeded rule wipe iterations for %s", bin)
}

func insertReturn(ctx context.Context, r shell.Runner, bin, comment string, rule ...string) error {
	checkArgs := append([]string{"-C", "DOCKER-USER"}, rule...)
	if _, _, err := r.Run(ctx, bin, checkArgs...); err == nil {
		return nil
	}
	insertArgs := append([]string{"-I", "DOCKER-USER", "-m", "comment", "--comment", comment}, rule...)
	_, stderr, err := r.Run(ctx, bin, insertArgs...)
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", bin, strings.Join(insertArgs, " "), err, stderr)
	}
	return nil
}

func sanitizeComment(s string) string {
	s = strings.NewReplacer("/", "-", ":", "-", ".", "-").Replace(s)
	if len(s) > 24 {
		s = s[:24]
	}
	return s
}