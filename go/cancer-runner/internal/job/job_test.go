package job_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cancer-research/cancer-runner/internal/job"
)

func writeJobFile(t *testing.T, dir string, cfg *job.Config) string {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal job: %v", err)
	}
	path := filepath.Join(dir, "job.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write job file: %v", err)
	}
	return path
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := &job.Config{
		ID:             "test-001",
		Command:        "echo",
		Args:           []string{"hello"},
		WorkingDir:     dir,
		TimeoutSeconds: 30,
	}
	path := writeJobFile(t, dir, cfg)

	loaded, err := job.LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if loaded.ID != "test-001" {
		t.Errorf("ID: got %q want %q", loaded.ID, "test-001")
	}
	if loaded.Command != "echo" {
		t.Errorf("Command: got %q want %q", loaded.Command, "echo")
	}
}

func TestValidate_Valid(t *testing.T) {
	dir := t.TempDir()
	cfg := &job.Config{
		ID:             "valid",
		Command:        "echo",
		Args:           []string{"hi"},
		WorkingDir:     dir,
		TimeoutSeconds: 10,
		LogPath:        filepath.Join(dir, "job.log"),
		StdoutPath:     filepath.Join(dir, "stdout.log"),
		StderrPath:     filepath.Join(dir, "stderr.log"),
	}
	if err := job.Validate(cfg); err != nil {
		t.Errorf("unexpected validation error: %v", err)
	}
}

func TestValidate_MissingID(t *testing.T) {
	cfg := &job.Config{Command: "echo"}
	if err := job.Validate(cfg); err == nil {
		t.Error("expected error for missing id")
	}
}

func TestValidate_MissingCommand(t *testing.T) {
	cfg := &job.Config{ID: "x"}
	if err := job.Validate(cfg); err == nil {
		t.Error("expected error for missing command")
	}
}

func TestValidate_ShellMetacharInCommand(t *testing.T) {
	cfg := &job.Config{ID: "x", Command: "echo; rm -rf /"}
	if err := job.Validate(cfg); err == nil {
		t.Error("expected error for shell metachars in command")
	}
}

func TestValidate_NetworkPath(t *testing.T) {
	cfg := &job.Config{
		ID:      "x",
		Command: "echo",
		LogPath: "//remote/share/log.txt",
	}
	if err := job.Validate(cfg); err == nil {
		t.Error("expected error for network log path")
	}
}

func TestValidate_NegativeTimeout(t *testing.T) {
	cfg := &job.Config{ID: "x", Command: "echo", TimeoutSeconds: -1}
	if err := job.Validate(cfg); err == nil {
		t.Error("expected error for negative timeout")
	}
}

func TestValidate_NonexistentWorkingDir(t *testing.T) {
	cfg := &job.Config{
		ID:         "x",
		Command:    "echo",
		WorkingDir: "/this/path/does/not/exist/anywhere",
	}
	if err := job.Validate(cfg); err == nil {
		t.Error("expected error for nonexistent working_dir")
	}
}
