package apply

import (
	"context"
	"fmt"
	"strings"

	"github.com/securemyvps/securemyvps/pkg/backup"
	"github.com/securemyvps/securemyvps/pkg/plan"
	"github.com/securemyvps/securemyvps/pkg/remediate"
	"github.com/securemyvps/securemyvps/pkg/rollback"
	"github.com/securemyvps/securemyvps/pkg/shell"
	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

// Options controls apply behavior.
type Options struct {
	DryRun      bool
	Yes         bool
	PlanOpts    plan.Options
	ArmRollback bool
}

// Result summarizes one apply run.
type Result struct {
	BackupID string
	Applied  []string
	Skipped  []string
}

// Run executes automated remediations.
func Run(ctx context.Context, r shell.Runner, collected facts.Facts, results []checks.Result, opt Options) (Result, error) {
	actions := plan.Build(collected, results, opt.PlanOpts)
	var res Result
	if opt.DryRun {
		for _, a := range actions {
			if a.Automated {
				res.Applied = append(res.Applied, "[dry-run] "+a.RuleID+": "+a.Title)
			} else {
				res.Skipped = append(res.Skipped, a.RuleID+": "+a.SkipReason)
			}
		}
		return res, nil
	}

	sess, err := backup.New()
	if err != nil {
		return res, err
	}
	res.BackupID = sess.ID

	needsTimer := false
	dockerGuardApplied := false
	for _, a := range actions {
		if !a.Automated {
			res.Skipped = append(res.Skipped, a.RuleID+": "+a.SkipReason)
			continue
		}
		if a.Risk == plan.RiskDisruptive {
			needsTimer = true
		}
		switch a.RuleID {
		case "VPS-UPD-001":
			if err := remediate.ApplyUnattendedUpgrades(ctx, r, sess); err != nil {
				return res, err
			}
			res.Applied = append(res.Applied, a.RuleID)
		case "VPS-SSH-002":
			if err := remediate.ApplySSH(ctx, r, sess, remediate.SSHOptions{DisablePassword: true}); err != nil {
				return res, err
			}
			res.Applied = append(res.Applied, a.RuleID)
		case "VPS-SSH-003":
			if err := remediate.ApplySSH(ctx, r, sess, remediate.SSHOptions{DisableRoot: true}); err != nil {
				return res, err
			}
			res.Applied = append(res.Applied, a.RuleID)
		case "VPS-SSH-CRYPTO":
			if err := remediate.ApplySSH(ctx, r, sess, remediate.SSHOptions{ModernCrypto: true}); err != nil {
				return res, err
			}
			res.Applied = append(res.Applied, a.RuleID)
		case "VPS-FW-001":
			if err := remediate.ApplyUFWDefaultDeny(ctx, r); err != nil {
				return res, err
			}
			res.Applied = append(res.Applied, a.RuleID)
		case "VPS-FW-002", "VPS-WEB-001":
			if dockerGuardApplied {
				res.Applied = append(res.Applied, a.RuleID+"(already applied)")
				continue
			}
			if err := remediate.ApplyDockerUserGuard(ctx, r, sess, collected); err != nil {
				return res, err
			}
			dockerGuardApplied = true
			res.Applied = append(res.Applied, a.RuleID)
		default:
			res.Skipped = append(res.Skipped, a.RuleID+": no executor wired")
		}
	}

	if needsTimer && opt.ArmRollback && res.BackupID != "" {
		if err := rollback.Arm(ctx, r, res.BackupID); err != nil {
			return res, fmt.Errorf("apply succeeded but rollback timer failed: %w — run undo manually if locked out", err)
		}
	}
	return res, nil
}

// FormatResult prints apply outcome.
func FormatResult(before, after checks.Summary, res Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Backup ID: %s\n", res.BackupID)
	if len(res.Applied) > 0 {
		b.WriteString("Applied: ")
		b.WriteString(strings.Join(res.Applied, ", "))
		b.WriteString("\n")
	}
	if len(res.Skipped) > 0 {
		b.WriteString("Skipped: ")
		b.WriteString(strings.Join(res.Skipped, "; "))
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Score before: %d (%s)\n", before.Score, before.Grade)
	fmt.Fprintf(&b, "Score after:  %d (%s)\n", after.Score, after.Grade)
	if res.BackupID != "" {
		fmt.Fprintf(&b, "\nIf SSH still works in a second terminal, run: securemyvps confirm --id %s\n", res.BackupID)
		fmt.Fprintf(&b, "Otherwise wait %ds for automatic undo, or: securemyvps undo --id %s\n", rollback.TimerSeconds, res.BackupID)
	}
	return b.String()
}