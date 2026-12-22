package plan

import (
	"fmt"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

// Risk tier for a remediation action.
type Risk string

const (
	RiskSafe       Risk = "safe"
	RiskModerate   Risk = "moderate"
	RiskDisruptive Risk = "disruptive"
)

// Action is one automated fix securemyvps can apply.
type Action struct {
	RuleID      string `json:"rule_id"`
	Risk        Risk   `json:"risk"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Automated   bool   `json:"automated"`
	SkipReason  string `json:"skip_reason,omitempty"`
}

// Options filter which actions appear in a plan.
type Options struct {
	Only []string
	Skip []string
	Risk Risk // empty = all
}

// Build lists actions for failed/warn checks that have automation.
func Build(f facts.Facts, results []checks.Result, opt Options) []Action {
	byID := map[string]checks.Result{}
	for _, r := range results {
		byID[r.ID] = r
	}
	candidates := []Action{
		{
			RuleID: "VPS-UPD-001", Risk: RiskSafe,
			Title:       "Enable unattended security updates (Debian/Ubuntu)",
			Description: "Writes apt periodic config and enables apt-daily timers when missing.",
			Automated:   true,
		},
		{
			RuleID: "VPS-SSH-002", Risk: RiskDisruptive,
			Title:       "Disable SSH password and keyboard-interactive authentication",
			Description: "Writes /etc/ssh/sshd_config.d/00-securemyvps.conf and reloads sshd after sshd -t.",
			Automated:   true,
		},
		{
			RuleID: "VPS-SSH-003", Risk: RiskDisruptive,
			Title:       "Disable direct root SSH login",
			Description: "Sets PermitRootLogin no in the securemyvps sshd drop-in.",
			Automated:   true,
		},
		{
			RuleID: "VPS-SSH-CRYPTO", Risk: RiskModerate,
			Title:       "Enable modern SSH ciphers and post-quantum hybrid KEX",
			Description: "Adds KexAlgorithms/Ciphers/MACs to the sshd drop-in when OpenSSH supports them.",
			Automated:   true,
		},
		{
			RuleID: "VPS-FW-001", Risk: RiskDisruptive,
			Title:       "Enable UFW default deny with SSH allowed",
			Description: "UFW only: default deny incoming, allow OpenSSH, enable IPv6 — arms rollback timer.",
			Automated:   f.Firewall.Backend == "ufw" || f.Firewall.Backend == "",
		},
		{
			RuleID: "VPS-WEB-001", Risk: RiskDisruptive,
			Title:       "DOCKER-USER: Cloudflare-only ingress on ports 80/443",
			Description: "Inserts DOCKER-USER rules so only Cloudflare origin ranges reach published web ports; drops direct internet hits.",
			Automated:   f.Docker.Present && f.Docker.Readable,
		},
		{
			RuleID: "VPS-FW-002", Risk: RiskModerate,
			Title:       "DOCKER-USER: drop internet ingress to published container ports",
			Description: "Same apply as VPS-WEB-001 plus DROP rules for other publicly published TCP ports (bindings stay; ingress filtered).",
			Automated:   f.Docker.Present && f.Docker.Readable,
		},
	}

	var out []Action
	for _, a := range candidates {
		if !matchFilter(a.RuleID, opt) {
			continue
		}
		if opt.Risk != "" && a.Risk != opt.Risk {
			continue
		}
		res, ok := byID[strings.TrimSuffix(a.RuleID, "-CRYPTO")]
		if a.RuleID == "VPS-SSH-CRYPTO" {
			// optional baseline; include when ssh available
			if !f.SSH.Available {
				a.SkipReason = "SSH facts unavailable"
				a.Automated = false
			}
			out = append(out, a)
			continue
		}
		if !ok {
			continue
		}
		switch res.Status {
		case checks.StatusPass, checks.StatusNotApplicable:
			continue
		}
		if a.RuleID == "VPS-FW-001" && f.Firewall.Backend != "" && f.Firewall.Backend != "ufw" {
			a.Automated = false
			a.SkipReason = fmt.Sprintf("automatic UFW apply not available for backend %q yet", f.Firewall.Backend)
		}
		if (a.RuleID == "VPS-FW-002" || a.RuleID == "VPS-WEB-001") && (!f.Docker.Present || !f.Docker.Readable) {
			a.Automated = false
			a.SkipReason = "docker metadata unreadable — run as root"
		}
		if a.RuleID == "VPS-SSH-002" || a.RuleID == "VPS-SSH-003" {
			if !hasLoginKey(f) {
				a.Automated = false
				a.SkipReason = "no valid authorized_keys found for a sudo-capable user — install a key first"
			}
		}
		out = append(out, a)
	}
	return out
}

func matchFilter(ruleID string, opt Options) bool {
	if len(opt.Only) == 0 {
		// apply only filter below
	} else {
		found := false
		for _, id := range opt.Only {
			if id == ruleID || strings.TrimSuffix(id, "-CRYPTO") == ruleID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for _, id := range opt.Skip {
		if id == ruleID {
			return false
		}
	}
	return true
}

func hasLoginKey(f facts.Facts) bool {
	for _, uk := range f.SSH.AuthorizedKeys {
		if uk.Keys > 0 && (uk.Login || uk.Admin) {
			return true
		}
	}
	return false
}

// FormatText prints the plan for humans.
func FormatText(actions []Action) string {
	if len(actions) == 0 {
		return "No automated remediations selected (everything passing or manual-only).\n"
	}
	var b strings.Builder
	for i, a := range actions {
		auto := "manual"
		if a.Automated {
			auto = "automated"
		}
		fmt.Fprintf(&b, "%d) [%s/%s] %s — %s\n", i+1, a.Risk, auto, a.RuleID, a.Title)
		fmt.Fprintf(&b, "   %s\n", a.Description)
		if a.SkipReason != "" {
			fmt.Fprintf(&b, "   skip: %s\n", a.SkipReason)
		}
	}
	return b.String()
}