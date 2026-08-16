# Cancer Usage

Cancer is a lightweight, local-first binary research platform for authorized defensive work.

## What Cancer is

- A workspace-scoped tool for artifact ingestion, static analysis, function review, harness generation, fuzzing, crash triage, reporting, MCP integration, and agent workflows.
- A CLI-first system with matching API and browser UI surfaces.
- Evidence-first by default, with approval gates for sensitive steps.

## What Cancer is not

- An exploit generation framework.
- A stealth or evasion toolkit.
- A credential theft or persistence platform.
- A public-target attack workflow.

## Quick start

```bash
uv run cancer init my-research
uv run cancer ingest ./sample.bin
uv run cancer analyze --artifact <artifact-id>
uv run cancer explain artifact <artifact-id>
uv run cancer harness generate --artifact <artifact-id> --type file
uv run cancer fuzz create --artifact <artifact-id> --engine afl++ --harness <harness-id>
uv run cancer crash import --campaign <campaign-id>
uv run cancer report generate --artifact <artifact-id>
uv run cancer agent plan --artifact <artifact-id>
```

## UI quick start

Open the home page in the browser and use the links for Artifacts, Analysis, Functions, Harnesses, Fuzz, Crashes, Reports, MCP, and Agent mode.

## MCP quick start

Run the server with `cancer mcp serve` from the workspace root and point your MCP client at that command.

## Demo quick start

Build the toy target under `examples/demo-target/`, then run `python examples/demo-workflow/run_demo.py`.
Use `--dry-run` if you only want to preview the commands.

## Agent quick start

Create a transparent plan with `cancer agent plan --artifact <artifact-id>`, inspect it with `cancer agent show <plan-id>`, and approve gated steps explicitly.

## Environment variables

- `CANCER_WORKSPACE_ROOT`
- `CANCER_LLM_PROVIDER`
- `CANCER_LLM_BASE_URL`
- `CANCER_LLM_API_KEY`
- `CANCER_LLM_MODEL`
- `CANCER_LLM_TIMEOUT_SECONDS`

## External tool requirements

Some features use optional local tools when available:

- `file`
- `strings`
- `readelf`
- `checksec`
- `rabin2`
- `afl-fuzz`

Cancer falls back to safe degraded behavior when optional tools are missing.

For the demo workflow, AFL++ is optional and the workflow uses mock explanation mode when no LLM API key is configured.
