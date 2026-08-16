# ♋ Cancer — v0.2.0

Cancer is a lightweight, AI-assisted binary vulnerability research platform.

Cancer is built for authorized defensive research only.

**v0.2.0** ships a **chat-first UI** — a ChatGPT-style research cockpit with a three-column layout, approval gates, evidence-first messages, and tool execution cards. See [docs/chat-ui.md](docs/chat-ui.md).

This repository currently includes the core implementation through Phase 16:

- `cancer` CLI
- FastAPI API with `/health`
- local `.cancer/` workspace creation
- SQLite-backed project metadata
- **Chat-first React/Vite TypeScript UI** (Phase 15)
- **Backend-persisted research threads and chat messages** (Phase 16)

Phase 2 adds artifact ingestion, listing, and detail views.
Phase 3 adds lightweight static analysis, strings, imports, and hardening inspection.
Phase 4 adds evidence-first LLM explanations with cached notes.
Phase 5 adds function extraction, function risk scoring, and function-level explanations.
Phase 6 adds safe fuzzing harness generation with templates for local or lab workflows.
Phase 7 adds fuzz campaign management with a lightweight local AFL++ runner.
Phase 8 adds crash triage import, deduplication, and evidence-first crash explanations.
Phase 9 adds evidence-first findings and Markdown report generation.
Phase 10 adds a thin MCP-compatible stdio server.
Phase 11 adds transparent agent mode with approval-gated execution.
Phase 12 adds an interactive terminal cockpit inspired by modern AI coding CLIs.
Phase 13 adds optional Ghidra headless enrichment for deeper function context.
Phase 14 adds advanced patch diffing — three-layer function matching, composite risk scoring, root-cause candidate ranking, LLM-powered diff explanations, and diff reports. See [docs/patch-diffing.md](docs/patch-diffing.md).
Phase 15 adds a chat-first UI redesign — ChatGPT-style research cockpit with sidebar, approval gates, evidence cards, and tool execution cards. See [docs/chat-ui.md](docs/chat-ui.md).
Phase 16 adds backend-persisted research threads, chat messages, and tool execution records via SQLite. Threads survive page reloads and browser changes. localStorage is retained as offline fallback with a one-time migration banner. See [docs/chat-persistence.md](docs/chat-persistence.md).

## Quick start (Chat UI)

```bash
# 1. Start the API
cancer api serve --reload

# 2. Open the chat UI in browser
#    http://localhost:8000
#    or for hot-reload dev:
make ui-dev   # opens http://localhost:5173
```

The UI opens at `/` with the chat-first cockpit. Start a new research thread and type:

```
Analyze latest artifact
```

or use slash commands:

```
/analyze latest
/explain latest
/functions latest
/ghidra latest
/report latest
```

See [docs/chat-ui.md](docs/chat-ui.md) for the full prompt reference, approval gate behavior, and safety policy.

## Quick start (CLI)

# CLI examples
cancer --help
cancer version
cancer init demo
cancer ingest ./sample.bin
cancer artifact list
cancer analyze --artifact <artifact-id>
cancer chat
cancer strings --artifact <artifact-id>
cancer imports --artifact <artifact-id>
cancer hardening --artifact <artifact-id>
cancer functions --artifact <artifact-id>
cancer harness generate --artifact <artifact-id> --type file
cancer fuzz create --artifact <artifact-id> --engine afl++ --harness <harness-id>
cancer crash import --campaign <campaign-id>
cancer report generate --artifact <artifact-id>
cancer agent plan --artifact <artifact-id>
cancer ghidra check
cancer ghidra analyze --artifact <artifact-id>
cancer ghidra functions --artifact <artifact-id>
cancer api serve --reload
cancer mcp serve
```

## Interactive CLI

Run `cancer chat` to open the interactive Cancer cockpit. The same session is also available through `cancer interactive` and `cancer tui`.

The interactive mode shows the current workspace, project, artifact summary, recent activity, and quick commands on startup. It accepts slash commands such as `/help`, `/status`, `/artifacts`, `/analyze latest`, `/explain latest`, `/functions latest`, `/harness latest`, `/fuzz status latest`, `/ghidra check`, `/ghidra analyze latest`, `/ghidra functions latest`, `/crashes`, `/reports`, `/agent plan latest`, `/clear`, and `/exit`.

Natural-language input is routed deterministically for common defensive research tasks like analyzing the latest artifact, explaining a binary, listing high-risk functions, generating a harness template, creating a fuzz campaign, importing crashes, generating a report, and planning next steps.

Approval is required before workspace-mutating actions such as harness generation, fuzz campaign creation or start, artifact ingest, report generation, and similar long-running jobs. Requests for exploit generation, weaponized payloads, stealth, persistence, malware deployment, or unauthorized access are blocked.

## Installation

1. Clone the repository:

```bash
git clone <repo> && cd cancer
```

2. Create a Python 3.11 virtualenv and install in editable mode:

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
python -m pip install -e .[dev]
```

3. Copy `.env.example` to `.env` and update variables as needed.

The API serves the UI from the same process, so `cancer api serve` is enough for local UI browsing at `/` or `/ui/`.

## Docker

Build and run locally:

```bash
docker build -t cancer:local .
docker compose up --build
```

API will be available at http://localhost:8000 and the UI at http://localhost:8000/ui if present.

## UI quickstart

1. Start the API server: `cancer api serve --reload`
2. Open `/` in a browser.
3. Navigate through Dashboard, Artifacts, Analysis, Functions, Harnesses, Fuzz, Crashes, Patch Diffs, Reports, MCP, and Agent mode.

For frontend development:

```bash
make ui-install
make ui-dev
```

For production UI build:

```bash
make ui-build
```

## Demo workflow

Cancer includes a fully local demo workflow built around a toy C target under [examples/demo-target](examples/demo-target).

Run the walkthrough with:

```bash
python examples/demo-workflow/run_demo.py
```

Dry-run mode prints the planned commands without executing them:

```bash
python examples/demo-workflow/run_demo.py --dry-run
```

See [docs/demo.md](docs/demo.md) for build steps, optional fuzzing, and troubleshooting.

## What Cancer is

- A local, workspace-scoped platform for defensive binary research.
- Evidence-first by design.
- CLI/API/UI/MCP/Agent surfaces over the same core services.

## What Cancer is not

- Not an exploit generation framework.
- Not a stealth/evasion toolkit.
- Not a credential theft or persistence framework.
- Not a public-target attack platform.

## LLM configuration

Cancer supports an OpenAI-compatible provider via environment variables:

```bash
CANCER_LLM_PROVIDER=openai-compatible
CANCER_LLM_BASE_URL=https://api.openai.com/v1
CANCER_LLM_API_KEY=your-api-key
CANCER_LLM_MODEL=gpt-4o-mini
```

If the provider is left disabled, direct LLM-backed explanation commands and endpoints will still report a clear configuration error.
`cancer chat` uses deterministic fallback summaries for explanation-style prompts so the session keeps working offline.

## Environment variables

- `CANCER_WORKSPACE`
- `CANCER_WORKSPACE_ROOT` (backward-compatible alias)
- `CANCER_DB_URL`
- `CANCER_LLM_PROVIDER`
- `CANCER_LLM_BASE_URL`
- `CANCER_LLM_API_KEY`
- `CANCER_LLM_MODEL`
- `CANCER_LLM_TIMEOUT_SECONDS`

Missing LLM credentials do not break non-LLM features.

## Workspace layout

Cancer stores project state under `.cancer/`:

- `.cancer/artifacts/`
- `.cancer/analysis/`
- `.cancer/harnesses/`
- `.cancer/fuzz/`
- `.cancer/crashes/`
- `.cancer/reports/`
- `.cancer/agents/`
- `.cancer/notes/`
- `.cancer/cancer.db`

Path handling is centralized and constrained to the local workspace and `.cancer/` boundary.

## Agent mode

Agent mode creates a transparent, step-by-step plan for an artifact and stops at approval gates before any harness, fuzz, or report-writing action. Plans, steps, and execution logs are stored in the workspace database and surfaced in the CLI, API, and UI.

Use the CLI or open the UI page at `/ui/agent` to create, inspect, run, approve, and reject agent steps.

See [docs/agent.md](docs/agent.md) for the workflow details.

## Harness generation

Harness generation writes one folder per harness under `.cancer/harnesses/`. Each folder contains a generated harness source file, a `README.md`, and a `build.sh` helper.

Generated templates are generic starting points only. You must customize the parser entry point, seed corpus, protocol framing, and build options before using them in your own isolated lab environment.

## Fuzz campaigns

Campaigns are stored under `.cancer/fuzz/<campaign-id>/` with separate `corpus/`, `out/`, and `logs/` folders. The runner stores the campaign log in `logs/campaign.log` and tracks crash and hang counts from the output tree.

Starting a campaign requires an explicit confirmation prompt in the CLI and a confirmed request in the API/UI. The runner is intended for authorized local or lab fuzzing only.

## Crash triage

Crash records are imported from fuzz campaign output trees under `.cancer/fuzz/<campaign-id>/out/**/crashes/` and `.cancer/fuzz/<campaign-id>/out/**/hangs/`. Importing a campaign deduplicates records by stack evidence, input hash, and fallback filename signals when needed.

Use `cancer crash import --campaign <campaign-id>` to ingest new crash and hang candidates, `cancer crash list` to browse stored records, and `cancer crash explain <crash-id>` to generate an evidence-first LLM note.

The UI includes a crash triage page at `/ui/crashes`.

## Reports

Reports are stored under `.cancer/reports/<report-id>/report.md`. When HTML export is requested, the workspace also receives `.cancer/reports/<report-id>/report.html`, but Markdown remains the primary source of truth.

Use `cancer report generate --artifact <artifact-id>`, `cancer report generate --crash <crash-id>`, or `cancer report generate --finding <finding-id>` to create an evidence-first report. Use `cancer report list` and `cancer report show <report-id>` to review stored reports.

The UI includes a report page at `/ui/reports`.

The UI also includes an agent page at `/ui/agent`.

## Ghidra enrichment

Cancer can optionally ingest Ghidra headless exports for richer function names, callers/callees, xrefs, and decompiled previews. It is enrichment only and never required for the base workflow.

See [docs/ghidra.md](docs/ghidra.md) for setup, analysis commands, and the files written under `.cancer/analysis/ghidra/`.

## MCP Server

Cancer includes a thin MCP-compatible stdio server for AI IDEs and agent clients. See [docs/mcp.md](docs/mcp.md) for the `cancer mcp serve` command, approval model, and example client configuration.

## Additional docs

- [docs/usage.md](docs/usage.md)
- [docs/demo.md](docs/demo.md)
- [docs/interactive-cli.md](docs/interactive-cli.md)
- [docs/mcp.md](docs/mcp.md)
- [docs/ghidra.md](docs/ghidra.md)
- [docs/agent.md](docs/agent.md)
- [docs/ui.md](docs/ui.md)
- [docs/dependency-policy.md](docs/dependency-policy.md)
- [docs/safety.md](docs/safety.md)
- [docs/chat-ui.md](docs/chat-ui.md)
- [docs/release-v0.2.0.md](docs/release-v0.2.0.md)
- [CHANGELOG.md](CHANGELOG.md)

## External tool requirements

Cancer can use optional local tools when available: `file`, `strings`, `readelf`, `checksec`, `rabin2`, and `afl-fuzz`.

When tools are missing, Cancer prefers warnings and degraded behavior instead of hard crashes where possible.

## Optional Ghidra

Cancer can enrich function analysis with a local Ghidra headless install. Ghidra is never required for any base workflow. When configured, it adds richer function names, callers/callees, xrefs, and decompiled previews.

See [docs/ghidra.md](docs/ghidra.md) for setup.

## Optional Go Runner

The Go-based subprocess supervisor (`go/cancer-runner`) is used for isolated AFL++ fuzz campaign execution. It is optional — campaign management and all other features work without it.

See [docs/go-runner.md](docs/go-runner.md) for build and configuration.

## Safety Boundaries

Cancer is a defensive research platform. The following are blocked in all surfaces (chat UI, interactive CLI, API):

- Exploit generation or weaponized payload creation
- Privilege escalation workflows
- Lateral movement or persistence tooling
- Stealth or evasion assistance
- Malware deployment
- Public-target or unauthorized-target attack workflows
- ROP chain or shellcode generation

All mutating or long-running actions require explicit approval before execution. See [docs/safety.md](docs/safety.md).

## Known Limitations (v0.2.0)

- Chat thread persistence is browser-local only (localStorage); server-side sync is a future roadmap item.
- No streaming tool output yet — full API response required before the tool card renders.
- Fuzz campaign creation from the chat UI may guide users to the web page when harness IDs are needed.
- Ghidra is optional and requires a local headless install.
- AFL++ is optional and required only for real fuzz campaigns.
- Patch diffing is heuristic and is not proof of exploitability.
- `npm audit` reports two moderate dev-only vulnerabilities in esbuild via Vite ≤ 6.4.1 (dev server only; production build unaffected; see [docs/release-v0.2.0.md](docs/release-v0.2.0.md)).
- Some binary analysis features depend on optional external tools (`file`, `strings`, `readelf`, `checksec`, `rabin2`).

## Status

Phases 2 through 15 are implemented and tested. See [CHANGELOG.md](CHANGELOG.md) for a full history and [docs/release-v0.2.0.md](docs/release-v0.2.0.md) for the v0.2.0 release notes.
