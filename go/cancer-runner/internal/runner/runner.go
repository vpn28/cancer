// Package runner implements job execution with timeout, stdout/stderr capture,
// and structured log output. It intentionally never uses a shell interpreter —
// all commands are passed directly to exec.Command with explicit args.
package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/cancer-research/cancer-runner/internal/job"
	"github.com/cancer-research/cancer-runner/internal/process"
)

// Run executes a job and returns a populated Result.
// It never starts a shell — exec.Command is called with the command and its
// args directly, matching the design requirement.
func Run(cfg *job.Config) *job.Result {
	start := time.Now()
	result := &job.Result{
		JobID:      cfg.ID,
		StdoutPath: cfg.StdoutPath,
		StderrPath: cfg.StderrPath,
		LogPath:    cfg.LogPath,
	}

	// Open log file (for job-level events, separate from stdout/stderr).
	logFile, logClose, err := openOptionalFile(cfg.LogPath)
	if err != nil {
		return finishResult(result, start, 1, false, fmt.Sprintf("cannot open log file: %v", err))
	}
	defer logClose()

	writeLog(logFile, fmt.Sprintf("[cancer-runner] job=%s command=%s starting", cfg.ID, cfg.Command))

	// Open stdout/stderr capture files.
	stdoutFile, stdoutClose, err := openOptionalFile(cfg.StdoutPath)
	if err != nil {
		writeLog(logFile, fmt.Sprintf("[cancer-runner] error opening stdout: %v", err))
		return finishResult(result, start, 1, false, fmt.Sprintf("cannot open stdout file: %v", err))
	}
	defer stdoutClose()

	stderrFile, stderrClose, err := openOptionalFile(cfg.StderrPath)
	if err != nil {
		writeLog(logFile, fmt.Sprintf("[cancer-runner] error opening stderr: %v", err))
		return finishResult(result, start, 1, false, fmt.Sprintf("cannot open stderr file: %v", err))
	}
	defer stderrClose()

	// Resolve working directory.
	wd := cfg.WorkingDir
	if wd == "" {
		wd, _ = os.Getwd()
	} else if !filepath.IsAbs(wd) {
		if abs, err := filepath.Abs(wd); err == nil {
			wd = abs
		}
	}

	// Build context with optional timeout.
	var ctx context.Context
	var cancel context.CancelFunc
	if cfg.TimeoutSeconds > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(cfg.TimeoutSeconds)*time.Second)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	defer cancel()

	// Build command — no shell, explicit args only.
	cmd := exec.CommandContext(ctx, cfg.Command, cfg.Args...) //nolint:gosec
	cmd.Dir = wd

	// Build environment: inherit parent env, then apply overrides.
	if len(cfg.Env) > 0 {
		env := os.Environ()
		for k, v := range cfg.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}

	// Wire stdout/stderr: tee to both log and capture files.
	var stdoutWriter, stderrWriter io.Writer = os.Stdout, os.Stderr
	if stdoutFile != nil {
		stdoutWriter = io.MultiWriter(os.Stdout, stdoutFile)
	}
	if stderrFile != nil {
		stderrWriter = io.MultiWriter(os.Stderr, stderrFile)
	}
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter

	writeLog(logFile, fmt.Sprintf("[cancer-runner] job=%s pid=starting wd=%s", cfg.ID, wd))

	if err := cmd.Start(); err != nil {
		writeLog(logFile, fmt.Sprintf("[cancer-runner] job=%s failed to start: %v", cfg.ID, err))
		return finishResult(result, start, 1, false, fmt.Sprintf("failed to start command: %v", err))
	}

	writeLog(logFile, fmt.Sprintf("[cancer-runner] job=%s pid=%d running", cfg.ID, cmd.Process.Pid))

	waitErr := cmd.Wait()
	elapsed := time.Since(start)

	timedOut := ctx.Err() == context.DeadlineExceeded
	exitCode := 0
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	} else if waitErr != nil {
		exitCode = 1
	}

	var errMsg interface{}
	if waitErr != nil && !timedOut {
		errMsg = waitErr.Error()
	} else if timedOut {
		errMsg = fmt.Sprintf("timed out after %ds", cfg.TimeoutSeconds)
	}

	ok := waitErr == nil && !timedOut
	result.OK = ok
	result.ExitCode = exitCode
	result.TimedOut = timedOut
	result.DurationMS = elapsed.Milliseconds()
	result.Error = errMsg

	if timedOut {
		writeLog(logFile, fmt.Sprintf("[cancer-runner] job=%s timed_out=true duration_ms=%d", cfg.ID, elapsed.Milliseconds()))
	} else {
		writeLog(logFile, fmt.Sprintf("[cancer-runner] job=%s exit_code=%d duration_ms=%d ok=%v", cfg.ID, exitCode, elapsed.Milliseconds(), ok))
	}

	return result
}

// openOptionalFile opens path for append-write if non-empty; returns noop closers for "".
func openOptionalFile(path string) (*os.File, func(), error) {
	if path == "" {
		return nil, func() {}, nil
	}
	f, err := process.OpenOrCreate(path)
	if err != nil {
		return nil, func() {}, err
	}
	return f, func() { _ = f.Close() }, nil
}

func writeLog(f *os.File, msg string) {
	if f == nil {
		return
	}
	ts := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	_, _ = fmt.Fprintf(f, "%s %s\n", ts, msg)
}

func finishResult(r *job.Result, start time.Time, exitCode int, timedOut bool, errMsg string) *job.Result {
	r.OK = false
	r.ExitCode = exitCode
	r.TimedOut = timedOut
	r.DurationMS = time.Since(start).Milliseconds()
	r.Error = errMsg
	return r
}

// WriteResult marshals result as pretty JSON and writes it to w.
func WriteResult(w io.Writer, result *job.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
