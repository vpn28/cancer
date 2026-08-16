# Cancer Demo Workflow — Complete Walkthrough

This document walks through the full Cancer research workflow using the toy demo target.
It covers every step from workspace initialization through UI browsing.

---

## Prerequisites

- Python 3.11+, Cancer installed (`python -m pip install -e .`)
- A C compiler for the optional build step (`gcc`, `clang`, `cc`, or MSVC)
- No AFL++, Ghidra, or real LLM API key required

---

## Step 1 — Initialize workspace

```bash
cancer init demo
```

This creates `.cancer/` under the current directory, sets up the SQLite database,
and registers a project named `demo`.

Expected output:
```
Workspace initialized: .cancer/
Project created: demo
```

---

## Step 2 — Ingest artifact

Build the demo binary first if you have a compiler:

```bash
make demo-build
```

Then ingest it:

```bash
cancer ingest examples/demo-target/demo_parser
```

Expected output:
```
Artifact ingested: <artifact-id>
Filename : demo_parser
SHA-256  : <hash>
```

You can also ingest the source file directly for a quick demo without a compiler:

```bash
cancer ingest examples/demo-target/demo_parser.c
```

---

## Step 3 — Analyze

```bash
cancer analyze --artifact latest
```

Expected output:
```
Analysis complete
Interesting strings: Content-Length, upload, token, /api/demo
Suspicious APIs   : memcpy, fopen, malloc, realloc, snprintf
Warnings          : unchecked copy pattern detected
```

---

## Step 4 — Review evidence

```bash
cancer explain artifact latest
```

If no LLM is configured, Cancer prints a deterministic fallback:
```
Hypothesis : demo_parser is a toy file-input parser with unsafe copy patterns.
Evidence   : memcpy into 32-byte buffer, attacker-controlled file path via argv[1], ...
Confidence : high
Next steps : generate harness, review touch_suspicious_patterns function
```

---

## Step 5 — Explore functions

```bash
cancer functions --artifact latest
```

Expected output:
```
touch_suspicious_patterns  risk=85  memcpy, snprintf
parse_demo                 risk=70  memcmp, strstr
main                       risk=55  fopen, fclose
read_all                   risk=40  malloc, realloc, fread
```

---

## Step 6 — Generate harness

File-input harness:
```bash
cancer harness generate --artifact latest --type file
```

AFL++ harness:
```bash
cancer harness generate --artifact latest --type afl
```

The harness templates are written to `.cancer/harnesses/<harness-id>/`.

---

## Step 7 — Generate report

```bash
cancer report generate --artifact latest
```

Expected output:
```
Report generated: <report-id>
Title: Static Analysis Review — demo_parser
Path : .cancer/reports/<report-id>/report.md
```

---

## Step 8 — View in UI

Start the API server:

```bash
cancer api serve
```

Open in a browser:
- `http://127.0.0.1:8000/ui/` — Dashboard

Navigate to each section to see populated demo records.

---

## Step 9 — Use cancer chat

```bash
cancer chat
```

At the prompt, try:

```
/status
/artifacts
analyze latest
explain latest
show functions
plan next steps
generate report
/agent plan latest
/exit
```

---

## Step 10 — Use Agent plan

```bash
cancer agent plan --artifact latest
```

Expected output:
```
Plan created: <plan-id>
Objective: evidence-first review
Steps: extract_signals, list_functions, generate_harness, create_fuzz_campaign, generate_report
```

Run the plan step by step from the UI at `http://127.0.0.1:8000/ui/agent`.

---

## Shortcut — run everything at once

```bash
python examples/demo-workflow/run_demo.py --keep-workspace
```

Or preload records for the UI without running the full pipeline:

```bash
python examples/demo-workflow/load_demo_workspace.py
cancer api serve
```

---

## Optional — fuzzing

Add `--run-fuzz` to enable a short local fuzz campaign:

```bash
python examples/demo-workflow/run_demo.py --run-fuzz --keep-workspace
```

Requires AFL++ (`afl-fuzz`). The seeds corpus is `examples/demo-target/seeds/`.

After fuzzing, import crashes:
```bash
cancer crash import --campaign <campaign-id>
```

---

## See also

- [docs/demo.md](demo.md) — full demo reference
- [examples/demo-workflow/demo_screens.md](../examples/demo-workflow/demo_screens.md) — screen-by-screen UI walkthrough
- [docs/interactive-cli.md](interactive-cli.md) — cancer chat reference
- [docs/agent.md](agent.md) — agent mode reference
