package remediate

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/securemyvps/securemyvps/pkg/backup"
	"github.com/securemyvps/securemyvps/pkg/shell"
)

const (
	autoUpgrades = "/etc/apt/apt.conf.d/20auto-upgrades"
)

// ApplyUnattendedUpgrades enables Debian/Ubuntu security auto-updates.
func ApplyUnattendedUpgrades(ctx context.Context, r shell.Runner, sess *backup.Session) error {
	if _, err := os.Stat("/etc/debian_version"); err != nil {
		return fmt.Errorf("unattended-upgrades automation supports Debian/Ubuntu only in v0.1")
	}
	if err := sess.Capture(autoUpgrades); err != nil {
		return err
	}
	content := `APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "0";
APT::Periodic::AutocleanInterval "7";
`
	if err := shell.WriteRoot(autoUpgrades, []byte(content), 0o644); err != nil {
		return err
	}
	_, stderr, err := r.Run(ctx, "apt-get", "install", "-y", "unattended-upgrades")
	if err != nil && !strings.Contains(stderr, "is already the newest version") {
		return fmt.Errorf("apt-get install unattended-upgrades: %v: %s", err, stderr)
	}
	for _, timer := range []string{"apt-daily.timer", "apt-daily-upgrade.timer"} {
		_, stderr, err := r.Run(ctx, "systemctl", "enable", "--now", timer)
		if err != nil {
			return fmt.Errorf("enable %s: %v: %s", timer, err, stderr)
		}
	}
	return nil
}