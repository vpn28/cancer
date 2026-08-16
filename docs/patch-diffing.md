# Advanced Patch Diffing

Patch diffing lets you compare two binary artifacts (before and after a patch) to identify which functions changed, estimate how much risk was reduced, and surface root-cause candidates for further manual review.

> **Safety language**: All diff outputs are *evidence-based hypotheses only*. They do not confirm exploitability, prove a vulnerability was fixed, or substitute for manual code review and testing.

---

## Table of Contents

1. [Overview](#overview)
2. [How It Works](#how-it-works)
3. [Quick Start](#quick-start)
4. [CLI Reference](#cli-reference)
5. [API Reference](#api-reference)
6. [Interactive Chat Commands](#interactive-chat-commands)
7. [MCP Tools](#mcp-tools)
8. [UI Walkthrough](#ui-walkthrough)
9. [Safety and Limitations](#safety-and-limitations)

---

## Overview

When a security patch ships for a binary, analysts need to understand:

- *Which* functions changed between the old and new build?
- *How much* did the attack surface shrink (or grow)?
- *Which* changed function is most likely to be the root-cause of a known crash or vulnerability?

cancer's patch diffing engine ingests two artifacts, matches functions across versions using a three-layer heuristic, computes a composite similarity score, and surfaces the results through the CLI, API, interactive chat, MCP, and web UI.

---

## How It Works

### 1. Function Matching (three-layer heuristic)

Functions are matched between old and new artifacts using three signals, applied in order of confidence:

| Layer | Signal | Confidence |
|---|---|---|
| 1 | Exact name match | High |
| 2 | Address + size proximity | Medium |
| 3 | Call graph and string similarity | Low |

Each matched pair is assigned a **similarity score** (0.0–1.0).

### 2. Composite Risk Scoring

For each matched pair the engine computes:

- `risk_delta` = `new_fn.risk_score - old_fn.risk_score`  
  Negative values indicate reduced risk.
- `rcc_score` (Root-Cause Candidate score) — a heuristic that combines:
  - Large negative risk delta
  - Function contains known dangerous call patterns (`memcpy`, `strcpy`, unchecked arithmetic)
  - Function appears in existing crash or finding records for either artifact

### 3. Root-Cause Candidates

Functions with `rcc_score ≥ 0.6` are promoted to **root-cause candidates** and surfaced at the top of the diff report. This list is *suggestive only* — a high RCC score means the function *warrants investigation*, not that it is definitively vulnerable.

---

## Quick Start

```bash
# 1. Ingest both binaries
cancer artifact ingest ./libfoo-1.0.so
# → Artifact ID: art-aaaa

cancer artifact ingest ./libfoo-1.1-patched.so
# → Artifact ID: art-bbbb

# 2. Create a diff record
cancer diff create art-aaaa art-bbbb
# → Created diff: diff-cccc

# 3. Run the diff engine
cancer diff run diff-cccc
# → Diff completed: 12 functions changed, risk delta -7

# 4. Inspect changed functions
cancer diff functions diff-cccc

# 5. Ask the LLM for an explanation
cancer diff explain diff-cccc

# 6. Generate a report
cancer diff report diff-cccc
```

---

## CLI Reference

All commands live under the `cancer diff` sub-command group.

### `cancer diff create <old-artifact-id> <new-artifact-id>`

Creates a new diff record in `created` status. Does not run analysis.

```bash
cancer diff create art-aaaa art-bbbb
```

### `cancer diff run <diff-id>`

Runs the diff engine: fetches or triggers analysis for both artifacts, matches functions, computes scores, and stores results. Transitions diff to `completed` or `failed`.

```bash
cancer diff run diff-cccc
```

### `cancer diff list`

Lists all diffs in the workspace with their status and basic statistics.

```bash
cancer diff list
```

### `cancer diff show <diff-id>`

Displays full details for a single diff: metadata, scores, root-cause candidates, changed strings.

```bash
cancer diff show diff-cccc
```

### `cancer diff functions <diff-id>`

Displays the changed-function table: names, change type, similarity score, risk delta, RCC score.

```bash
cancer diff functions diff-cccc
```

### `cancer diff explain <diff-id>`

Calls the configured LLM provider to generate a natural-language explanation of the diff. Cached after the first call.

```bash
cancer diff explain diff-cccc
```

### `cancer diff report <diff-id> [--format markdown|json]`

Generates and saves a full diff report. Default format is `markdown`.

```bash
cancer diff report diff-cccc --format markdown
```

---

## API Reference

The diff API is mounted at `/diffs`. All endpoints require the workspace to be initialised.

### `POST /diffs`

Create a diff record.

**Request body**:
```json
{
  "old_artifact_id": "art-aaaa",
  "new_artifact_id": "art-bbbb"
}
```

**Response** (`201 Created`):
```json
{
  "id": "diff-cccc",
  "status": "created",
  "old_artifact_id": "art-aaaa",
  "new_artifact_id": "art-bbbb",
  "created_at": "2024-01-01T00:00:00"
}
```

**curl example**:
```bash
curl -X POST http://localhost:8000/diffs \
  -H "Content-Type: application/json" \
  -d '{"old_artifact_id":"art-aaaa","new_artifact_id":"art-bbbb"}'
```

---

### `POST /diffs/{diff_id}/run`

Run the diff engine for an existing diff record.

```bash
curl -X POST http://localhost:8000/diffs/diff-cccc/run
```

---

### `GET /diffs`

List all diffs.

```bash
curl http://localhost:8000/diffs
```

**Response**:
```json
{
  "items": [...],
  "total": 3
}
```

---

### `GET /diffs/{diff_id}`

Get a single diff by ID.

```bash
curl http://localhost:8000/diffs/diff-cccc
```

---

### `GET /diffs/{diff_id}/functions`

Get the changed-function list for a completed diff.

```bash
curl http://localhost:8000/diffs/diff-cccc/functions
```

**Response**: Array of function-diff objects.

---

### `POST /explain/diff/{diff_id}`

Generate or retrieve a cached LLM explanation for a diff.

```bash
curl -X POST http://localhost:8000/explain/diff/diff-cccc
```

---

### `POST /reports`

Generate a report from a diff (set `diff_id` in the request body):

```bash
curl -X POST http://localhost:8000/reports \
  -H "Content-Type: application/json" \
  -d '{"diff_id":"diff-cccc"}'
```

---

## Interactive Chat Commands

The interactive shell (`cancer chat`) supports patch diffing via both slash commands and natural language.

### Slash commands

| Command | Description |
|---|---|
| `/diff list` | List all diffs |
| `/diff create <old-id> <new-id>` | Create a diff *(approval required)* |
| `/diff run <diff-id>` | Run the diff engine *(approval required)* |
| `/diff show <diff-id>` | Show diff details |
| `/diff explain <diff-id>` | LLM explanation |
| `/diff functions <diff-id>` | Show changed functions |
| `/diff report <diff-id>` | Generate report *(approval required)* |

### Natural language examples

- `compare artifact art-aaaa with art-bbbb`
- `list diffs`
- `show diff diff-cccc`
- `explain diff diff-cccc`
- `explain patch diff-cccc`
- `run diff diff-cccc`
- `changed functions for diff-cccc`
- `diff functions diff-cccc`

---

## MCP Tools

The cancer MCP server exposes six diff-related tools.

| Tool | Approval required | Description |
|---|---|---|
| `cancer_diff_list` | No | List all diffs |
| `cancer_diff_show` | No | Show a diff by ID |
| `cancer_diff_explain` | No | LLM explanation for a diff |
| `cancer_diff_functions` | No | Changed functions for a diff |
| `cancer_diff_create` | **Yes** | Create a new diff record |
| `cancer_diff_run` | **Yes** | Run the diff engine |

Tools marked *approval required* will prompt the user before executing when connected via an MCP client that honours the approval protocol.

**Example tool call** (JSON-RPC):
```json
{
  "method": "tools/call",
  "params": {
    "name": "cancer_diff_show",
    "arguments": { "diff_id": "diff-cccc" }
  }
}
```

---

## UI Walkthrough

The **Patch Diffs** page is accessible from the left navigation bar.

### Create a diff

1. Enter the **Old Artifact ID** and **New Artifact ID** in the form at the top of the page.
2. Click **Create Diff**. The new record appears in the table with status `created`.

### Run a diff

Click the **Run** button on a `created` diff row. The status transitions to `running`, then `completed` or `failed`.

### View changed functions

Click **Functions** on a `completed` diff row to expand the changed-function table. Columns:

| Column | Description |
|---|---|
| Old name | Function name in the old artifact |
| New name | Function name in the new artifact (may differ if renamed) |
| Change type | `modified`, `added`, `removed`, `renamed` |
| Similarity | 0.0–1.0. Lower means larger change. |
| Risk delta | `new_risk - old_risk`. Negative = reduced risk. |
| RCC score | Root-cause candidate score (0.0–1.0). ≥0.6 = candidate. |

### LLM explanation

Click **Explain** on a `completed` diff row to request an LLM explanation. The explanation is cached and displayed in the detail panel below the table.

### Generate a report

Click **Report** on a `completed` diff row to generate a markdown report. A link to the saved report appears in the diff detail panel.

---

## Safety and Limitations

- **Hypothesis only**: All diff output is based on static heuristics. It does not confirm that a vulnerability was fixed, introduced, or exploited.
- **Requires manual validation**: Root-cause candidates, risk deltas, and RCC scores must be manually reviewed by a qualified analyst before drawing any security conclusions.
- **No dynamic analysis**: The diff engine does not execute code. It analyses binary structure, call graphs, and string tables only.
- **Compiler artefacts**: Optimisation, link-time inlining, and PIC relocation can cause functions to appear renamed or heavily modified even when the source is unchanged.
- **LLM explanations are not authoritative**: LLM-generated text is suggestive and may be incorrect. It does not substitute for manual decompilation and review.
- **Single-binary scope**: The diff engine operates on one old binary and one new binary. It does not handle multi-binary patch sets or firmware images containing multiple ELF objects.
