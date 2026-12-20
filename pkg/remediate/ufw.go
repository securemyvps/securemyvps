package remediate

import (
	"context"
	"fmt"

	"github.com/securemyvps/securemyvps/pkg/shell"
)

// ApplyUFWDefaultDeny enables UFW with deny incoming and OpenSSH allowed.
func ApplyUFWDefaultDeny(ctx context.Context, r shell.Runner) error {
	if _, err := r.LookPath("ufw"); err != nil {
		return fmt.Errorf("ufw not installed")
	}
	steps := [][]string{
		{"ufw", "default", "deny", "incoming"},
		{"ufw", "default", "allow", "outgoing"},
		{"ufw", "allow", "OpenSSH"},
		{"ufw", "--force", "enable"},
	}
	for _, args := range steps {
		_, stderr, err := r.Run(ctx, args[0], args[1:]...)
		if err != nil {
			return fmt.Errorf("%s: %v: %s", args[0], err, stderr)
		}
	}
	return nil
}