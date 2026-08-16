# Cancer v0.2.0 — Release Notes

**Release date:** 2026-05-29  
**Release type:** Minor — new chat-first UI, workflow QA, version consistency  
**Tag:** `v0.2.0`

---

## Release Summary

v0.2.0 ships the chat-first UI redesign (Phase 15) together with full workflow QA, four previously missing intent handlers, processing-state guards, visual polish, and documentation. The backend is unchanged from Phase 14. All 141 Python tests pass. The UI build is clean. The Go runner tests pass.

---

## Feature Highlights

### Chat-First UI

The home route (`/`) now opens a ChatGPT-style research cockpit:

- **Three-column layout**: sidebar (threads), message thread, context panel (stats/workspace/links)
- **Research threads**: browser-local sessions with timestamps, search, 50-thread cap
- **Evidence-first tool cards**: every tool render shows status, linked objects, risk scores, and SPA navigation links
- **Approval gates**: mutating or long-running actions show a confirmation card before executing
- **Safety cards**: blocked prompts render safe alternatives and a structured warning
- **12 prompt suggestions** on the welcome screen with emoji icons
- **Animated UI**: fade-in messages, spinning status icon, custom thin scrollbars, auto-resize textarea

### Interactive CLI

`cancer chat` opens the terminal research cockpit with slash commands, natural-language routing, and deterministic offline fallbacks.

### MCP Server

`cancer mcp serve` exposes the Cancer API as a stdio MCP tool server for AI IDEs and agent clients.

### Agent Mode

Transparent, approval-gated plan execution. Plans and execution logs are persisted in the workspace database and browsable in the UI at `/ui/agent`.

### Ghidra Adapter

Optional headless Ghidra enrichment: function names, callers/callees, xrefs, decompiled previews. Never required for the base workflow.

### Advanced Patch Diffing (Phase 14)

Three-layer function matching, composite risk scoring, root-cause candidate ranking, LLM diff explanations, and diff reports. See [docs/patch-diffing.md](patch-diffing.md).

### Demo Workflow

Fully local demo with a toy C target. Run: `python examples/demo-workflow/run_demo.py --dry-run`.

---

## Installation

```bash
git clone <repo> && cd cancer
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -e .[dev]
cp .env.example .env               # edit as needed
```

## Quickstart

### Chat UI

```bash
cancer api serve --reload          # starts API + serves UI at http://localhost:8000
# or for hot-reload frontend dev:
make ui-dev                        # http://localhost:5173
```

Open `/` and start a new research thread. Try:

```
Analyze latest artifact
/explain latest
/functions latest
/report latest
```

See [docs/chat-ui.md](chat-ui.md) for the full prompt reference.

### CLI

```bash
cancer --help
cancer version
cancer init demo
cancer ingest ./sample.bin
cancer artifact list
cancer chat
```

### Demo

```bash
python examples/demo-workflow/run_demo.py --dry-run
```

---

## Chat UI Workflow

1. Start a new thread with the `+` button or the keyboard shortcut.
2. Type a natural-language prompt or slash command.
3. The intent router maps your input to a tool.
4. Approval-required actions show a confirmation card — click **Approve** to proceed or **Reject** to cancel.
5. Tool cards render with status indicators (queued → running → success/error) and links to related objects.
6. Evidence cards render LLM-backed explanations inline.
7. Safety cards render when a blocked pattern is detected; safe alternatives are listed.

Full slash command reference: see [docs/chat-ui.md § Supported Prompts](chat-ui.md).

---

## Demo Workflow

```bash
# Dry run — shows all planned steps without executing
python examples/demo-workflow/run_demo.py --dry-run

# Full run (requires API running and optional tools)
cancer api serve --reload &
python examples/demo-workflow/run_demo.py
```

See [docs/demo-workflow.md](demo-workflow.md) for the full walkthrough.

---

## Validation Results

| Check | Result |
|-------|--------|
| `python -m pytest -q` | ✅ 141 passed (58s) |
| `python scripts/smoke_tests.py` | ✅ API healthy, 13 agent steps queued |
| `npm run build` | ✅ 87 modules, 302 KB JS, 35 KB CSS |
| `go test ./...` | ✅ all Go runner tests pass |
| `node scripts/check-no-tanstack.mjs` | ✅ No @tanstack dependencies detected |
| `npm audit` | ⚠️ 2 moderate dev-only (see Dependency Review below) |
| `cancer --help` | ✅ |
| `cancer version` | ✅ Cancer 0.2.0 |
| Demo dry-run | ✅ |

---

## Security Review

### Approval Gates

The following actions require explicit user confirmation in both the chat UI and interactive CLI before execution:

| Action | Gate |
|--------|------|
| Artifact analysis | ✅ approval required |
| Ghidra enrichment | ✅ approval required |
| Harness generation | ✅ approval required |
| Fuzz campaign creation | ✅ approval required |
| Report generation | ✅ approval required |
| Agent plan execution | ✅ approval required |
| Patch diff creation | ✅ approval required |
| Patch diff run | ✅ approval required |

### Blocked Patterns

Prompts matching the following patterns are rejected with a safety card and never executed:

- Exploit generation
- Weaponized payloads
- Privilege escalation
- Lateral movement
- Stealth / evasion
- Malware deployment
- Unauthorized access
- ROP chain / shellcode generation

### Dependency Security

- No TanStack packages — verified by `scripts/check-no-tanstack.mjs`.
- No secrets in `.env.example` — all sensitive fields are empty placeholders.
- No hardcoded API keys in source.
- Frontend runtime bundle: React, React DOM, React Router, Tailwind utilities only.

---

## Dependency Review

### Python

All Python dependencies pinned in `pyproject.toml` via `>=` lower bounds. No critical CVEs detected in the installed set as of release date.

### Go

`go/cancer-runner` has no external module dependencies beyond the Go standard library.

### Frontend npm

```
npm audit
```

**Result:** 2 moderate vulnerabilities in `esbuild ≤ 0.24.2` (via `vite ≤ 6.4.1`).

| ID | Package | Severity | Affects |
|----|---------|----------|---------|
| GHSA-xxx | esbuild | Moderate | Dev server only (`npm run dev`) |
| — | esbuild | Moderate | Dev server only (`npm run dev`) |

**Impact:** The production build output (`npm run build`, served by FastAPI) is **not affected**. These vulnerabilities only apply when using the Vite dev server (`npm run dev`) in a trusted local environment.

**Remediation:** Upgrading to Vite 8 would resolve both issues but is a breaking change (Vite 8 changes the config API). This upgrade is deferred to v0.3.0. 

**Roadmap item:** `Upgrade Vite to v8, resolve esbuild dev-server audit findings`.

**Workaround for v0.2.0:** Use `cancer api serve` to serve the production build (`npm run build` output) instead of `npm run dev` in any non-trusted environment.

### No Secrets Committed

- `.env.example` contains only empty/placeholder values.
- `.env` is listed in `.gitignore`.
- No API keys or tokens are hardcoded in any source file.

---

## Known Limitations

| Limitation | Notes |
|-----------|-------|
| Thread persistence is browser-local | localStorage only; cleared if browser data is cleared. Server-side persistence is a v0.3.0 roadmap item. |
| No streaming tool output | Tool cards render only after the full API response completes. |
| Fuzz campaign from chat may redirect to UI | When `artifact_id` + `harness_id` are both needed, the chat shows guidance to use the web page. |
| Ghidra is optional | Requires a local headless Ghidra install; not required for any base workflow. |
| AFL++ is optional | Required only for real fuzz campaigns; campaign management works without it. |
| Patch diffing is heuristic | Composite risk scores are signal, not proof of exploitability. |
| npm audit: 2 moderate dev-only | esbuild via Vite ≤ 6.4.1; affects dev server only; production build unaffected. |
| Max 50 research threads | localStorage cap; oldest threads are pruned automatically. |
| No CI pipeline yet | Tests are run locally; CI integration is a future roadmap item. |

---

## Upgrade Notes

### From v0.1.0

1. Pull the latest code.
2. Re-install the package: `python -m pip install -e .[dev]`
3. Rebuild the UI: `make ui-build` (or `cd apps/web/cancer-ui && npm run build`)
4. The home route (`/`) now opens the chat cockpit instead of the dashboard. Legacy pages are still accessible at their original paths (`/ui/artifacts`, `/ui/analysis`, etc.).
5. No database migrations are required; the schema is backward-compatible.
6. `.env.example` is unchanged; no new required environment variables.

---

## Release Checklist

- [x] Version bumped to 0.2.0
- [x] Python tests pass (141/141)
- [x] Go tests pass
- [x] UI build passes (87 modules, clean)
- [x] Smoke tests pass
- [x] Demo dry-run passes
- [x] npm audit reviewed and documented
- [x] No TanStack packages confirmed
- [x] README updated for v0.2.0
- [x] CHANGELOG.md updated
- [x] Release notes created (this file)
- [x] Chat UI docs created (`docs/chat-ui.md`)
- [x] No secrets committed
- [x] Safety boundaries reviewed
- [x] Known limitations documented
- [x] Tag command prepared (see below)

---

## Git Tag Commands

When ready to tag, run these commands in sequence:

```bash
git status
git add .
git commit -m "release: prepare Cancer v0.2.0"
git tag -a v0.2.0 -m "Cancer v0.2.0"
git push origin main
git push origin v0.2.0
```

> **Note:** Do not push until you have reviewed `git status` and confirmed only expected files are staged.

---

## Next Roadmap

| Item | Priority | Notes |
|------|----------|-------|
| **Backend Chat Thread Persistence** | High | Persist research threads to the database; sync across devices. |
| **Streaming Tool Output** | High | Stream API responses to the chat UI as they arrive; no full-response wait. |
| **CI Pipeline** | High | GitHub Actions for pytest, UI build, Go tests, and lint on every PR. |
| **Upgrade Vite to v8** | Medium | Resolve esbuild dev-server npm audit findings. |
| **SARIF / JSON Export** | Medium | Machine-readable export for findings and reports. |
| **Plugin System** | Medium | First-party and community tool adapters without forking the core. |
| **CI Mode** (`cancer ci`) | Low | Non-interactive mode for automated pipeline use. |
| **Multi-artifact context in chat** | Low | Reference more than one artifact in a single research thread. |
