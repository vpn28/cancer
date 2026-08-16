package job

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config is the input job configuration read from a JSON file.
type Config struct {
	ID             string            `json:"id"`
	Command        string            `json:"command"`
	Args           []string          `json:"args"`
	WorkingDir     string            `json:"working_dir"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	Env            map[string]string `json:"env"`
	LogPath        string            `json:"log_path"`
	StdoutPath     string            `json:"stdout_path"`
	StderrPath     string            `json:"stderr_path"`
}

// Result is written to stdout as JSON after a job finishes.
type Result struct {
	OK         bool        `json:"ok"`
	JobID      string      `json:"job_id"`
	ExitCode   int         `json:"exit_code"`
	TimedOut   bool        `json:"timed_out"`
	DurationMS int64       `json:"duration_ms"`
	StdoutPath string      `json:"stdout_path"`
	StderrPath string      `json:"stderr_path"`
	LogPath    string      `json:"log_path"`
	Error      interface{} `json:"error"` // null or string
}

// LoadConfig reads and parses a job JSON file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read job file: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("cannot parse job JSON: %w", err)
	}
	return &cfg, nil
}

// Validate checks that a Config is structurally valid before execution.
func Validate(cfg *Config) error {
	if cfg.ID == "" {
		return errors.New("job id is required")
	}
	if cfg.Command == "" {
		return errors.New("command is required")
	}

	// Reject absolute-path injection via shell metacharacters in command.
	for _, ch := range []string{";", "&", "|", "`", "$", "(", ")", "<", ">", "\n", "\r"} {
		if strings.Contains(cfg.Command, ch) {
			return fmt.Errorf("command contains forbidden character: %q", ch)
		}
	}

	// Validate working directory exists.
	if cfg.WorkingDir != "" {
		wd := cfg.WorkingDir
		if !filepath.IsAbs(wd) {
			abs, err := filepath.Abs(wd)
			if err != nil {
				return fmt.Errorf("cannot resolve working_dir: %w", err)
			}
			wd = abs
		}
		if info, err := os.Stat(wd); err != nil || !info.IsDir() {
			return fmt.Errorf("working_dir does not exist or is not a directory: %s", cfg.WorkingDir)
		}
	}

	// Validate log/output paths are local (not network paths).
	for name, path := range map[string]string{
		"log_path":    cfg.LogPath,
		"stdout_path": cfg.StdoutPath,
		"stderr_path": cfg.StderrPath,
	} {
		if path == "" {
			continue
		}
		if strings.HasPrefix(path, "//") || strings.HasPrefix(path, `\\`) {
			return fmt.Errorf("%s must be a local path, not a network path: %s", name, path)
		}
	}

	if cfg.TimeoutSeconds < 0 {
		return errors.New("timeout_seconds must be >= 0")
	}
	return nil
}
