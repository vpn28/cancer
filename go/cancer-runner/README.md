# cancer-runner

Lightweight subprocess supervisor for the Cancer binary vulnerability research platform.

## Overview

`cancer-runner` is an optional Go binary that provides:
- Deterministic process lifecycle control (start, timeout, kill)
- Separate stdout / stderr / log file capture
- Structured JSON result output for easy Python consumption
- Explicit `exec.Command` invocation — **no shell interpreter**

## Build

```bash
cd go/cancer-runner
go build ./cmd/cancer-runner
```

Or use the Makefile from the project root:

```bash
make runner-build
```

## Usage

```
cancer-runner version
cancer-runner validate --job job.json
cancer-runner run     --job job.json
```

### Job JSON format

```json
{
  "id": "job_001",
  "command": "afl-fuzz",
  "args": ["-i", "corpus", "-o", "out", "--", "./harness"],
  "working_dir": "/workspace",
  "timeout_seconds": 3600,
  "env": {},
  "log_path":    ".cancer/jobs/job_001/job.log",
  "stdout_path": ".cancer/jobs/job_001/stdout.log",
  "stderr_path": ".cancer/jobs/job_001/stderr.log"
}
```

### Result JSON format

```json
{
  "ok": true,
  "job_id": "job_001",
  "exit_code": 0,
  "timed_out": false,
  "duration_ms": 1234,
  "stdout_path": "...",
  "stderr_path": "...",
  "log_path": "...",
  "error": null
}
```

## Security notes

- Does **not** expose a network listener
- Does **not** use a shell interpreter
- Commands are passed as explicit argv, not shell strings
- Working directory is validated to exist before execution
- Log paths are checked for network-path prefixes and rejected

## Running tests

```bash
cd go/cancer-runner
go test ./...
```
