package shell

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Runner executes local commands (mockable in tests).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)
	LookPath(name string) (string, error)
}

// Exec is the live command runner.
type Exec struct{}

func (Exec) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	bin, err := exec.LookPath(name)
	if err != nil {
		return "", "", err
	}
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // binary resolved via LookPath; args from remediation layer
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err = cmd.Run()
	return strings.TrimSpace(out.String()), strings.TrimSpace(errb.String()), err
}

func (Exec) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

// WriteRoot writes data as root-owned root-readable file (must run as root).
func WriteRoot(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepathDir(path), ".securemyvps-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install %s: %w", path, err)
	}
	return nil
}

func filepathDir(path string) string {
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[:i]
	}
	return "."
}