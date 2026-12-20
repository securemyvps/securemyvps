package rollback

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/securemyvps/securemyvps/pkg/shell"
)

const (
	TimerSeconds = 180
	UnitPrefix   = "securemyvps-rollback-"
)

// Arm starts a dead-man timer that runs undo unless disarmed with confirm.
func Arm(ctx context.Context, r shell.Runner, backupID string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("rollback timer requires root")
	}
	if _, err := r.LookPath("systemd-run"); err != nil {
		return fmt.Errorf("systemd-run not found: rollback timer unavailable (%w)", err)
	}
	unit := UnitPrefix + backupID
	self, err := os.Executable()
	if err != nil {
		return err
	}
	_, stderr, err := r.Run(ctx, "systemd-run",
		"--on-active="+fmt.Sprint(TimerSeconds),
		"--unit="+unit,
		self, "undo", "--id", backupID, "--force",
	)
	if err != nil {
		return fmt.Errorf("arm rollback timer: %v: %s", err, stderr)
	}
	return nil
}

// Disarm stops the active rollback timer for backupID.
func Disarm(ctx context.Context, r shell.Runner, backupID string) error {
	unit := UnitPrefix + backupID
	_, stderr, err := r.Run(ctx, "systemctl", "stop", unit+".timer", unit+".service")
	if err != nil && !strings.Contains(stderr, "not loaded") {
		_, stderr2, err2 := r.Run(ctx, "systemctl", "reset-failed", unit+".service")
		_ = stderr2
		if err2 != nil {
			return fmt.Errorf("disarm rollback: %v (%s)", err, stderr)
		}
	}
	return nil
}