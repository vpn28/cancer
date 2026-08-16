# Interactive CLI

## Overview

`cancer chat` opens a terminal-based research cockpit for local, authorized defensive binary analysis. It is intentionally evidence-first and uses the same core services as the rest of Cancer instead of a separate execution path.

The same mode is also available through `cancer interactive` and `cancer tui`.

## Starting

```bash
cancer chat
```

On startup Cancer shows:

- Banner with the current workspace, project, artifact summary, and recent activity
- Quick commands for the most common workflows
- A status panel that includes Ghidra readiness when configured

## Slash Commands

Supported commands include:

- `/help`
- `/status`
- `/artifacts`
- `/analyze <artifact-id|latest>`
- `/explain <artifact-id|latest>`
- `/functions <artifact-id|latest>`
- `/harness <artifact-id|latest>`
- `/fuzz status <campaign-id|latest>`
- `/ghidra check`
- `/ghidra analyze <artifact-id|latest>`
- `/ghidra functions <artifact-id|latest>`
- `/crashes`
- `/reports`
- `/agent plan <artifact-id|latest>`
- `/clear`
- `/exit`

## Natural Language Examples

The router is deterministic and intentionally simple. Examples:

- `analyze latest artifact`
- `explain this binary`
- `show high risk functions`
- `generate afl harness`
- `create a fuzz campaign`
- `import crashes`
- `generate report`
- `plan next steps for latest artifact`
- `run ghidra on latest`
- `explain this function with decompiled context`
- `what should I do next?`

## Approval Gates

Cancer asks for explicit approval before actions that mutate the workspace or start long-running jobs. That includes harness generation, fuzz campaign creation or start, artifact ingest, crash import, report generation, and Ghidra analysis.

When approval is needed, the session shows a preview and then asks:

```text
Approve? [y/N]
```

If Ghidra is disabled or misconfigured, Cancer reports that clearly and falls back to the lightweight function extractor instead of crashing.

## Safety Boundaries

Cancer blocks requests for exploit generation, weaponized payloads, stealth, evasion, persistence, malware deployment, credential theft, unauthorized access, and public-target attack workflows.

The interactive CLI stays local by default and is meant for authorized research only.

## LLM Fallbacks

If an LLM provider is configured, `explain` and related summary flows can use it. If the provider is disabled or unavailable, Cancer falls back to deterministic evidence-first summaries so the session still works offline.

## Troubleshooting

- If the workspace says no active project is available, run `cancer init <project-name>` first.
- If harness generation or analysis seems limited, check that the required local tools are installed.
- If Ghidra analysis says it is disabled or unavailable, run `cancer ghidra check` and verify `CANCER_GHIDRA_ENABLED` plus the headless path settings.
- If a fuzz campaign will not start, confirm that the workspace already has a compatible harness and that approval was granted.

## Limitations

- The interactive CLI is not a full-screen TUI; it is a Rich-powered terminal cockpit.
- It does not implement exploit generation or public-target workflows.
- Long-running fuzzing remains constrained by the availability of local tools such as AFL++.

---

## Demo examples

Run these commands after loading the demo workspace to see Cancer in action end-to-end.

### Start a session

```bash
cancer chat
```

### Check workspace status

```
/status
```

Expected output:
```
Workspace : .cancer/
Project   : demo-project
Artifacts : 1
```

### List artifacts

```
/artifacts
```

Expected output:
```
ID        Filename       Type        Ingested
───────── ────────────── ─────────── ────────
abc12…    demo_parser    ELF/C src   just now
```

### Analyze the demo artifact

```
analyze latest
```

or:

```
/analyze latest
```

Expected output:
```
Analysis complete
Interesting strings: Content-Length, upload, token, /api/demo
Suspicious APIs   : memcpy, fopen, malloc, snprintf
```

### Explain the demo artifact

```
explain latest
```

Expected output (mock mode without LLM):
```
Hypothesis : demo_parser is a toy file-input parser with unsafe copy patterns.
Evidence   : memcpy into 32-byte buffer without length check ...
Confidence : high
Next steps : generate harness → generate report
```

### Show high-risk functions

```
show functions
```

or:

```
/functions latest
```

Expected output:
```
touch_suspicious_patterns  risk=85
parse_demo                 risk=70
main                       risk=55
read_all                   risk=40
```

### Generate an AFL++ harness

```
generate afl harness
```

or:

```
/harness latest
```

### Plan next steps

```
plan next steps for latest artifact
```

or:

```
/agent plan latest
```

Expected output:
```
Plan created: <plan-id>
Steps: extract_signals → list_functions → generate_harness → create_fuzz_campaign → generate_report
```

### Generate a report

```
generate report
```

or:

```
/reports
```

### Exit

```
/exit
```

See [docs/demo-workflow.md](demo-workflow.md) for the complete walkthrough.