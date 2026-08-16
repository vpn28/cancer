# Go Runner

The Go runner is an **optional**, lightweight subprocess supervisor written in Go. It can be used in place of Python's `subprocess`-based process management when you want structured logging, guaranteed timeout enforcement, and a machine-readable JSON result record for every job.

## Why it exists

Python's `subprocess.Popen` is functional but leaves PID tracking, log capture, and timeout enforcement to the caller. The Go binary wraps all of this in a single process with:

- Structured (JSON) logging to a configurable log file
- Timeout via `context.WithTimeout` — the process is always killed when the budget expires
- Separate `stdout` and `stderr` log files per job
- A machine-readable JSON result written to stdout after the job completes
- No shell interpolation — the command and arguments are passed directly to `exec.Command`

## What it does NOT do

- It does **not** replace the Python runner for harness compilation or LLM calls
- It does **not** interface with Ghidra directly
- It does **not** run in a network-accessible mode — it is a local process supervisor only
- It is **not** required; Cancer falls back to the Python runner automatically when it is not configured

## Building

Prerequisites: Go 1.21 or later. See [https://go.dev/dl/](https://go.dev/dl/).

```sh
make runner-build
# Binary is written to bin/cancer-runner (or bin/cancer-runner.exe on Windows)
```

To run the Go test suite:

```sh
make runner-test
```

To remove the compiled binary:

```sh
make runner-clean
```

## Configuration

| Variable | Default | Description |
|---|---|---|
| `CANCER_RUNNER_ENABLED` | `false` | Set to `true` to activate the Go runner |
| `CANCER_RUNNER_PATH` | *(empty)* | Absolute path to the `cancer-runner` binary |
| `CANCER_RUNNER_TIMEOUT_SECONDS` | `3600` | Per-job timeout; overridden per campaign when available |

Add the following to your `.env` (or copy from `.env.example`):

```dotenv
CANCER_RUNNER_ENABLED=true
CANCER_RUNNER_PATH=/path/to/bin/cancer-runner
CANCER_RUNNER_TIMEOUT_SECONDS=3600
```

## Checking status

```sh
cancer runner check
```

Sample output when properly configured:

```
Enabled:       True
Configured:    True
Binary path:   /home/user/dev/cancer/bin/cancer-runner
Binary exists: True
Version:       cancer-runner v0.1.0
```

## Running a demo job

```sh
cancer runner run-demo
```

This executes an `echo` job through the runner and prints the result.

## How fuzzing uses it

When `CANCER_RUNNER_ENABLED=true` and the binary exists, `run_campaign()` in `cancer.core.fuzzing` will:

1. Build a `JobConfig` from the AFL++ command and campaign parameters
2. Call `run_job(settings, cfg)` which writes the config to a temporary JSON file and invokes `cancer-runner run --job <path>`
3. Launch the job in a background thread so the campaign record is immediately accessible
4. Update the campaign status to `"completed"` or `"failed"` when the runner exits

When the runner is not configured, `run_campaign()` falls through to the existing Python `subprocess.Popen` path without any change in behaviour.

## Fallback behaviour

The fallback is transparent:

- `is_runner_enabled(settings)` returns `False` if `CANCER_RUNNER_ENABLED` is `false` **or** the binary does not exist at `CANCER_RUNNER_PATH`
- `run_job()` returns a structured `JobResult(ok=False, error="…")` instead of raising
- `run_campaign()` uses the Python runner when `is_runner_enabled()` is `False`

## Known limitations

- On Windows, the `timeout_seconds` field maps to `context.WithTimeout` inside Go; this is reliable. However, the demo command uses `cmd /C echo` since plain `echo` is not an executable.
- The runner captures stdout/stderr to files but does not stream them live to the terminal during execution. Use the log files under `.cancer/fuzz/<campaign-id>/logs/` for real-time tail output.
- Ghidra analysis is not yet dispatched through the Go runner.
