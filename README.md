# ♋ Cancer

Cancer is a lightweight, AI-assisted binary vulnerability research platform.

This repository currently includes the core implementation through Phase 11:

- `cancer` CLI
- FastAPI API with `/health`
- local `.cancer/` workspace creation
- SQLite-backed project metadata
- a simple UI shell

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

## Quick start

```bash
uv sync
uv run cancer --help
uv run cancer version
uv run cancer init my-research
uv run cancer ingest ./sample.bin
uv run cancer artifact list
uv run cancer artifact show <artifact-id>
uv run cancer analyze --artifact <artifact-id>
uv run cancer strings --artifact <artifact-id>
uv run cancer imports --artifact <artifact-id>
uv run cancer hardening --artifact <artifact-id>
uv run cancer explain artifact <artifact-id>
uv run cancer explain risk <artifact-id>
uv run cancer functions --artifact <artifact-id>
uv run cancer function show <function-id>
uv run cancer explain function <function-id>
uv run cancer harness generate --artifact <artifact-id> --type file
uv run cancer harness generate --artifact <artifact-id> --type stdin
uv run cancer harness generate --artifact <artifact-id> --type afl
uv run cancer harness generate --artifact <artifact-id> --type libfuzzer
uv run cancer harness generate --artifact <artifact-id> --type boofuzz
uv run cancer harness list --artifact <artifact-id>
uv run cancer harness show <harness-id>
uv run cancer harness explain <harness-id>
uv run cancer fuzz create --artifact <artifact-id> --engine afl++ --harness <harness-id>
uv run cancer fuzz run <campaign-id>
uv run cancer fuzz status <campaign-id>
uv run cancer fuzz stop <campaign-id>
uv run cancer crash import --campaign <campaign-id>
uv run cancer crash list
uv run cancer crash list --campaign <campaign-id>
uv run cancer crash show <crash-id>
uv run cancer crash explain <crash-id>
uv run cancer report generate --artifact <artifact-id>
uv run cancer report generate --crash <crash-id>
uv run cancer report generate --finding <finding-id>
uv run cancer report list
uv run cancer report show <report-id>
uv run cancer agent plan --artifact <artifact-id>
uv run cancer agent show <plan-id>
uv run cancer agent run <plan-id>
uv run cancer agent approve <step-id>
uv run cancer agent reject <step-id>
uv run cancer mcp serve
uv run uvicorn apps.api.main:app --reload
```

## LLM configuration

Cancer supports an OpenAI-compatible provider via environment variables:

```bash
CANCER_LLM_PROVIDER=openai-compatible
CANCER_LLM_BASE_URL=https://api.openai.com/v1
CANCER_LLM_API_KEY=your-api-key
CANCER_LLM_MODEL=gpt-4o-mini
```

If the provider is left disabled, explanation commands and endpoints will fail with a clear configuration error.

## Agent mode

Agent mode creates a transparent, step-by-step plan for an artifact and stops at approval gates before any harness, fuzz, or report-writing action. Plans, steps, and execution logs are stored in the workspace database and surfaced in the CLI, API, and UI.

Use the CLI or open the UI page at `/ui/agents/` to create, inspect, run, approve, and reject agent steps.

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

The static UI includes a crash triage page at `/ui/crashes/`.

## Reports

Reports are stored under `.cancer/reports/<report-id>/report.md`. When HTML export is requested, the workspace also receives `.cancer/reports/<report-id>/report.html`, but Markdown remains the primary source of truth.

Use `cancer report generate --artifact <artifact-id>`, `cancer report generate --crash <crash-id>`, or `cancer report generate --finding <finding-id>` to create an evidence-first report. Use `cancer report list` and `cancer report show <report-id>` to review stored reports.

The static UI includes a report page at `/ui/reports/`.

The static UI also includes an agent page at `/ui/agents/`.

## MCP Server

Cancer includes a thin MCP-compatible stdio server for AI IDEs and agent clients. See [docs/mcp.md](docs/mcp.md) for the `cancer mcp serve` command, approval model, and example client configuration.

## Status

Phases 2 through 11 are implemented and tested. Later milestones in the development plan remain pending.
