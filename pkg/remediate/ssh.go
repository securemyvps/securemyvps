package remediate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/securemyvps/securemyvps/pkg/backup"
	"github.com/securemyvps/securemyvps/pkg/shell"
)

const sshDropIn = "/etc/ssh/sshd_config.d/00-securemyvps.conf"

// SSHOptions selects which sshd hardening lines to apply.
type SSHOptions struct {
	DisablePassword bool
	DisableRoot     bool
	ModernCrypto    bool
}

// ApplySSH writes the drop-in and reloads sshd after validation.
func ApplySSH(ctx context.Context, r shell.Runner, sess *backup.Session, opt SSHOptions) error {
	if err := sess.Capture(sshDropIn); err != nil {
		return err
	}
	lines := []string{
		"# Managed by securemyvps — changes may be overwritten on apply.",
	}
	if opt.DisablePassword {
		lines = append(lines,
			"PasswordAuthentication no",
			"KbdInteractiveAuthentication no",
			"PubkeyAuthentication yes",
		)
	}
	if opt.DisableRoot {
		lines = append(lines, "PermitRootLogin no")
	}
	if opt.ModernCrypto {
		lines = append(lines,
			"KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,sntrup761x25519-sha512@openssh.com",
			"Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
			"MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com",
		)
	}
	data := strings.Join(lines, "\n") + "\n"
	if err := os.MkdirAll(filepath.Dir(sshDropIn), 0o750); err != nil {
		return err
	}
	if err := shell.WriteRoot(sshDropIn, []byte(data), 0o644); err != nil {
		return err
	}
	_, stderr, err := r.Run(ctx, "sshd", "-t", "-f", "/etc/ssh/sshd_config")
	if err != nil {
		return fmt.Errorf("sshd -t failed: %v: %s", err, stderr)
	}
	svc := "ssh"
	if _, err := r.LookPath("systemctl"); err == nil {
		if _, _, e := r.Run(ctx, "systemctl", "status", "sshd"); e == nil {
			svc = "sshd"
		}
	}
	_, stderr, err = r.Run(ctx, "systemctl", "reload", svc)
	if err != nil {
		return fmt.Errorf("reload %s: %v: %s", svc, err, stderr)
	}
	return nil
}