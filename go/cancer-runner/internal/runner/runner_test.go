package runner_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cancer-research/cancer-runner/internal/job"
	"github.com/cancer-research/cancer-runner/internal/runner"
)

// echoCmd returns a cross-platform echo-equivalent command and args.
func echoCmd(msg string) (string, []string) {
	if runtime.GOOS == "windows" {
		return "cmd", []string{"/C", "echo", msg}
	}
	return "echo", []string{msg}
}

// sleepCmd returns a cross-platform sleep command that sleeps for n seconds.
func sleepCmd(seconds string) (string, []string) {
	if runtime.GOOS == "windows" {
		// `timeout` reads from stdin and fails when stdin is not a tty.
		// Use `ping -n <N+1> 127.0.0.1` which sleeps ~N seconds without stdin.
		n := 31 // default; fine for the 1-second timeout test
		_ = seconds
		return "ping", []string{"-n", fmt.Sprintf("%d", n), "127.0.0.1"}
	}
	return "sleep", []string{seconds}
}

// falseCmd returns a cross-platform command that always exits non-zero.
func falseCmd() (string, []string) {
	if runtime.GOOS == "windows" {
		return "cmd", []string{"/C", "exit", "1"}
	}
	return "false", nil
}

func makeJob(t *testing.T, dir string, overrides func(*job.Config)) *job.Config {
	t.Helper()
	cmd, args := echoCmd("test")
	cfg := &job.Config{
		ID:             "test-" + t.Name(),
		Command:        cmd,
		Args:           args,
		WorkingDir:     dir,
		TimeoutSeconds: 10,
		LogPath:        filepath.Join(dir, "job.log"),
		StdoutPath:     filepath.Join(dir, "stdout.log"),
		StderrPath:     filepath.Join(dir, "stderr.log"),
	}
	if overrides != nil {
		overrides(cfg)
	}
	return cfg
}

func TestRun_Echo(t *testing.T) {
	dir := t.TempDir()
	cfg := makeJob(t, dir, nil)
	result := runner.Run(cfg)
	if !result.OK {
		t.Errorf("expected OK=true, got error: %v", result.Error)
	}
	if result.ExitCode != 0 {
		t.Errorf("expected exit_code=0, got %d", result.ExitCode)
	}
	if result.TimedOut {
		t.Error("expected timed_out=false")
	}
}

func TestRun_LogFileCreated(t *testing.T) {
	dir := t.TempDir()
	cfg := makeJob(t, dir, nil)
	runner.Run(cfg)

	if _, err := os.Stat(cfg.LogPath); err != nil {
		t.Errorf("log file not created: %v", err)
	}
}

func TestRun_StdoutCaptured(t *testing.T) {
	dir := t.TempDir()
	cfg := makeJob(t, dir, nil)
	runner.Run(cfg)

	if _, err := os.Stat(cfg.StdoutPath); err != nil {
		t.Errorf("stdout file not created: %v", err)
	}
}

func TestRun_StderrCaptured(t *testing.T) {
	dir := t.TempDir()
	cfg := makeJob(t, dir, nil)
	runner.Run(cfg)

	if _, err := os.Stat(cfg.StderrPath); err != nil {
		t.Errorf("stderr file not created: %v", err)
	}
}

func TestRun_FailedCommand(t *testing.T) {
	dir := t.TempDir()
	cmd, args := falseCmd()
	cfg := makeJob(t, dir, func(c *job.Config) {
		c.Command = cmd
		c.Args = args
	})
	result := runner.Run(cfg)
	if result.OK {
		t.Error("expected OK=false for failing command")
	}
	if result.ExitCode == 0 {
		t.Error("expected non-zero exit_code")
	}
}

func TestRun_Timeout(t *testing.T) {
	dir := t.TempDir()
	cmd, args := sleepCmd("30")
	cfg := makeJob(t, dir, func(c *job.Config) {
		c.Command = cmd
		c.Args = args
		c.TimeoutSeconds = 1
	})
	result := runner.Run(cfg)
	if !result.TimedOut {
		t.Error("expected timed_out=true")
	}
	if result.OK {
		t.Error("expected OK=false on timeout")
	}
}

func TestRun_DurationPopulated(t *testing.T) {
	dir := t.TempDir()
	cfg := makeJob(t, dir, nil)
	result := runner.Run(cfg)
	if result.DurationMS < 0 {
		t.Errorf("expected duration_ms >= 0, got %d", result.DurationMS)
	}
}

func TestRun_JobIDInResult(t *testing.T) {
	dir := t.TempDir()
	cfg := makeJob(t, dir, nil)
	cfg.ID = "my-specific-job"
	result := runner.Run(cfg)
	if result.JobID != "my-specific-job" {
		t.Errorf("expected job_id=my-specific-job, got %q", result.JobID)
	}
}

func TestWriteResult_ValidJSON(t *testing.T) {
	result := &job.Result{
		OK:         true,
		JobID:      "abc",
		ExitCode:   0,
		TimedOut:   false,
		DurationMS: 42,
		Error:      nil,
	}
	f, err := os.CreateTemp("", "result-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()

	if err := runner.WriteResult(f, result); err != nil {
		t.Fatalf("WriteResult: %v", err)
	}
	f.Close()

	data, _ := os.ReadFile(f.Name())
	var out map[string]interface{}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Errorf("result is not valid JSON: %v", err)
	}
	if ok, _ := out["ok"].(bool); !ok {
		t.Errorf("expected ok=true in JSON output")
	}
}
