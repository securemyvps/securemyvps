package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/securemyvps/securemyvps/pkg/apply"
	"github.com/securemyvps/securemyvps/pkg/backup"
	"github.com/securemyvps/securemyvps/pkg/plan"
	"github.com/securemyvps/securemyvps/pkg/remediate"
	"github.com/securemyvps/securemyvps/pkg/rollback"
	"github.com/securemyvps/securemyvps/pkg/shell"
	"github.com/securemyvps/securemyvps/pkg/version"
	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
	"github.com/vpsinspect/vpsinspect/pkg/report"
	inspectver "github.com/vpsinspect/vpsinspect/pkg/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version", "-version":
		fmt.Println(version.Version)
	case "plan":
		os.Exit(cmdPlan(os.Args[2:]))
	case "apply":
		os.Exit(cmdApply(os.Args[2:]))
	case "confirm":
		os.Exit(cmdConfirm(os.Args[2:]))
	case "undo":
		os.Exit(cmdUndo(os.Args[2:]))
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `securemyvps %s — guided VPS hardening with rollback safety

Usage:
  securemyvps plan [--risk safe|moderate|disruptive] [--only RULE,...]
  securemyvps apply [--dry-run] [--risk ...] [--only ...] [--yes]
  securemyvps confirm --id BACKUP_ID
  securemyvps undo --id BACKUP_ID [--force]

Requires root for apply/undo. Runs vpsinspect checks in-process before and after apply.

One-liner (audit + guide + optional apply):
  curl -fsSL https://github.com/securemyvps/securemyvps/releases/latest/download/harden.sh | sudo bash -s -- plan

`, version.Version)
}

func cmdPlan(args []string) int {
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	risk := fs.String("risk", "", "filter actions by risk tier")
	only := fs.String("only", "", "comma-separated rule IDs")
	plainOut := fs.Bool("plain", false, "legacy layout for scripts")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	noAnimate := fs.Bool("no-animate", false, "disable progressive reveal between sections")
	_ = fs.Parse(args)

	collected, results, summary := audit()
	actions := plan.Build(collected, results, plan.Options{
		Only: splitCSV(*only),
		Risk: plan.Risk(*risk),
	})
	opts := report.DefaultOptions(os.Stdout, *noColor, *noAnimate)
	opts.Plain = *plainOut
	opts.Mode = report.ModePlan
	opts.ToolLabel = fmt.Sprintf("%s %s + %s %s", version.Name, version.Version, inspectver.Name, inspectver.Version)
	opts.PlanActions = toReportPlan(actions)
	report.Render(os.Stdout, collected, results, summary, opts)
	return 0
}

func toReportPlan(actions []plan.Action) []report.PlanAction {
	out := make([]report.PlanAction, 0, len(actions))
	for _, a := range actions {
		out = append(out, report.PlanAction{
			RuleID:     a.RuleID,
			Risk:       string(a.Risk),
			Title:      a.Title,
			Automated:  a.Automated,
			SkipReason: a.SkipReason,
		})
	}
	return out
}

func cmdApply(args []string) int {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "show actions without changing the system")
	yes := fs.Bool("yes", false, "skip interactive confirmation")
	risk := fs.String("risk", "", "only apply actions at this risk tier or lower is NOT enforced — use explicit --risk safe")
	only := fs.String("only", "", "comma-separated rule IDs")
	_ = fs.Parse(args)

	if os.Geteuid() != 0 && !*dryRun {
		fmt.Fprintln(os.Stderr, "apply requires root (use sudo)")
		return 1
	}
	if !*yes && !*dryRun {
		fmt.Fprintln(os.Stderr, "refusing to apply without --yes (or use --dry-run first)")
		return 1
	}

	ctx := context.Background()
	r := shell.Exec{}
	collected, results, before := audit()
	res, err := apply.Run(ctx, r, collected, results, apply.Options{
		DryRun:      *dryRun,
		Yes:         *yes,
		ArmRollback: !*dryRun,
		PlanOpts: plan.Options{
			Only: splitCSV(*only),
			Risk: plan.Risk(*risk),
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "apply failed: %v\n", err)
		return 1
	}
	_, _, after := audit()
	fmt.Print(apply.FormatResult(before, after, res))
	return 0
}

func cmdConfirm(args []string) int {
	fs := flag.NewFlagSet("confirm", flag.ExitOnError)
	id := fs.String("id", "", "backup ID from apply")
	_ = fs.Parse(args)
	if *id == "" {
		fmt.Fprintln(os.Stderr, "confirm requires --id BACKUP_ID")
		return 1
	}
	if err := rollback.Disarm(context.Background(), shell.Exec{}, *id); err != nil {
		fmt.Fprintf(os.Stderr, "confirm: %v\n", err)
		return 1
	}
	fmt.Println("Rollback timer disarmed. Backup kept at", backup.Root+"/"+*id)
	return 0
}

func cmdUndo(args []string) int {
	fs := flag.NewFlagSet("undo", flag.ExitOnError)
	id := fs.String("id", "", "backup ID to restore")
	force := fs.Bool("force", false, "skip confirmation")
	_ = fs.Parse(args)
	if *id == "" {
		*id = backup.LatestID()
	}
	if *id == "" {
		fmt.Fprintln(os.Stderr, "undo requires --id BACKUP_ID (no backups found)")
		return 1
	}
	if !*force {
		fmt.Fprintf(os.Stderr, "use --force to restore backup %s\n", *id)
		return 1
	}
	if err := backup.Restore(*id); err != nil {
		fmt.Fprintf(os.Stderr, "undo: %v\n", err)
		return 1
	}
	ctx := context.Background()
	runner := shell.Exec{}
	if err := remediate.RemoveDockerUserGuard(ctx, runner); err != nil {
		fmt.Fprintf(os.Stderr, "undo: clear docker guard rules: %v\n", err)
		return 1
	}
	fmt.Println("Restored backup", *id)
	return 0
}

func audit() (facts.Facts, []checks.Result, checks.Summary) {
	collected, err := facts.Collect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "collect facts: %v\n", err)
		os.Exit(1)
	}
	results := checks.Evaluate(collected)
	return collected, results, checks.Summarize(results)
}

func hostLine(f facts.Facts) string {
	if f.Host.Hostname != "" {
		return f.Host.Hostname
	}
	return f.OS.Summary()
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}