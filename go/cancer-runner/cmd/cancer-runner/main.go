// cancer-runner: lightweight subprocess supervisor for Cancer.
//
// Usage:
//
//	cancer-runner version
//	cancer-runner validate --job <job.json>
//	cancer-runner run     --job <job.json>
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/cancer-research/cancer-runner/internal/job"
	"github.com/cancer-research/cancer-runner/internal/runner"
)

const version = "0.2.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Printf("cancer-runner %s\n", version)

	case "validate":
		jobPath := flagValue(os.Args[2:], "--job")
		if jobPath == "" {
			fmt.Fprintln(os.Stderr, "error: --job is required")
			os.Exit(1)
		}
		cfg, err := job.LoadConfig(jobPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if err := job.Validate(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "validation error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok")

	case "run":
		jobPath := flagValue(os.Args[2:], "--job")
		if jobPath == "" {
			fmt.Fprintln(os.Stderr, "error: --job is required")
			os.Exit(1)
		}
		cfg, err := job.LoadConfig(jobPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			writeErrorResult(cfg, err)
			os.Exit(1)
		}
		if err := job.Validate(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "validation error: %v\n", err)
			writeErrorResult(cfg, err)
			os.Exit(1)
		}
		result := runner.Run(cfg)
		if err := runner.WriteResult(os.Stdout, result); err != nil {
			fmt.Fprintf(os.Stderr, "error writing result: %v\n", err)
			os.Exit(1)
		}
		if !result.OK {
			os.Exit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  cancer-runner version\n")
	fmt.Fprintf(os.Stderr, "  cancer-runner validate --job <job.json>\n")
	fmt.Fprintf(os.Stderr, "  cancer-runner run     --job <job.json>\n")
}

// flagValue finds --key value from args.
func flagValue(args []string, key string) string {
	for i, arg := range args {
		if arg == key && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// writeErrorResult emits a structured failure JSON to stdout so callers
// always receive machine-readable output even on startup errors.
func writeErrorResult(cfg *job.Config, err error) {
	id := "unknown"
	if cfg != nil {
		id = cfg.ID
	}
	result := &job.Result{
		OK:       false,
		JobID:    id,
		ExitCode: 1,
		Error:    err.Error(),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(result)
}
