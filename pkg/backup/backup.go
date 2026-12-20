package backup

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const Root = "/var/lib/securemyvps/backups"

// Manifest lists files captured before a change.
type Manifest struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Files     []File    `json:"files"`
}

// File is one backed-up path.
type File struct {
	Path    string `json:"path"`
	Mode    uint32 `json:"mode"`
	Missing bool   `json:"missing,omitempty"`
}

// Session accumulates backups for one apply run.
type Session struct {
	ID   string
	Dir  string
	Meta Manifest
}

// New creates a backup session directory.
func New() (*Session, error) {
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("backup requires root")
	}
	id := time.Now().UTC().Format("20060102T150405Z")
	dir := filepath.Join(Root, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Session{
		ID:  id,
		Dir: dir,
		Meta: Manifest{
			ID:        id,
			CreatedAt: time.Now().UTC(),
		},
	}, nil
}

// Capture copies path into the session if it exists.
func (s *Session) Capture(path string) error {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return fmt.Errorf("backup path must be absolute: %s", path)
	}
	info, err := os.Stat(path)
	entry := File{Path: path}
	if err != nil {
		if os.IsNotExist(err) {
			entry.Missing = true
			s.Meta.Files = append(s.Meta.Files, entry)
			return nil
		}
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("backup capture does not support directories yet: %s", path)
	}
	data, err := os.ReadFile(path) //nolint:gosec // fixed system path from remediation list
	if err != nil {
		return err
	}
	rel := filepath.Base(path)
	dest := filepath.Join(s.Dir, rel+".bak")
	if err := os.WriteFile(dest, data, info.Mode().Perm()); err != nil { //nolint:gosec // basename-only dest under session dir
		return err
	}
	entry.Mode = uint32(info.Mode().Perm())
	s.Meta.Files = append(s.Meta.Files, entry)
	return s.WriteManifest()
}

func (s *Session) WriteManifest() error {
	data, err := json.MarshalIndent(s.Meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.Dir, "manifest.json"), data, 0o600)
}

// Restore puts files back from a backup ID.
func Restore(id string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("undo requires root")
	}
	dir := filepath.Join(Root, id)
	metaPath := filepath.Join(dir, "manifest.json")
	data, err := os.ReadFile(metaPath) //nolint:gosec // fixed path under Root
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	var meta Manifest
	if err := json.Unmarshal(data, &meta); err != nil {
		return err
	}
	for _, f := range meta.Files {
		bak := filepath.Join(dir, filepath.Base(f.Path)+".bak")
		if f.Missing {
			_ = os.Remove(f.Path)
			continue
		}
		in, err := os.Open(bak) //nolint:gosec // controlled backup dir
		if err != nil {
			return err
		}
		out, err := os.OpenFile(f.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, os.FileMode(f.Mode))
		if err != nil {
			_ = in.Close()
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = in.Close()
			_ = out.Close()
			return err
		}
		_ = in.Close()
		_ = out.Close()
	}
	return nil
}

// LatestID returns the newest backup id or "".
func LatestID() string {
	entries, err := os.ReadDir(Root)
	if err != nil {
		return ""
	}
	var latest string
	for _, e := range entries {
		if e.IsDir() && e.Name() > latest {
			latest = e.Name()
		}
	}
	return latest
}