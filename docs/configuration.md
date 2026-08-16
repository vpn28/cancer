# Configuration

Configuration is read from environment variables with `CANCER_` prefix or from a local `.env` file.

Important variables (see `.env.example`):

- `CANCER_WORKSPACE` — preferred workspace root path.
- `CANCER_WORKSPACE_ROOT` — backward-compatible alias for older environments.
- `CANCER_DB_URL` — optional database URL; defaults to the SQLite file under `.cancer/cancer.db`.
- `CANCER_LLM_PROVIDER`, `CANCER_LLM_BASE_URL`, `CANCER_LLM_API_KEY`, `CANCER_LLM_MODEL` — LLM settings.
- `CANCER_GHIDRA_ENABLED` — enable optional Ghidra enrichment features.
- `CANCER_GHIDRA_HOME` — path to the local Ghidra install root, used to find `support/analyzeHeadless`.
- `CANCER_GHIDRA_HEADLESS_PATH` — explicit path to the headless launcher when you do not want Cancer to infer it.
- `CANCER_GHIDRA_TIMEOUT_SECONDS` — timeout for Ghidra headless runs, in seconds.
- `CANCER_RUNNER_ENABLED` — set to `true` to activate the optional Go subprocess supervisor.
- `CANCER_RUNNER_PATH` — absolute path to the compiled `cancer-runner` binary.
- `CANCER_RUNNER_TIMEOUT_SECONDS` — per-job timeout for the Go runner, in seconds (default 3600).
- `CANCER_LOG_LEVEL` — logging level (INFO, DEBUG, WARNING, ERROR).

Non-LLM features work without a configured API key. When a command does require LLM output, Cancer raises a clear configuration error instead of failing silently.

Ghidra support is optional. When it is disabled or misconfigured, Cancer falls back to the lightweight extractor and still shows function data, but it will mark Ghidra status as unavailable and keep the rest of the workflow working.

The API `/health` response reports the same version as `cancer version`, which makes release verification simple.

The backend serves the built frontend bundle from apps/web/cancer-ui/dist with SPA fallback under `/ui/*`.

## Chat persistence

Chat threads, messages, and tool execution records are stored in the Cancer SQLite database (same file as all other research data). No extra configuration is required — the tables are created automatically when the database is initialised.

The chat API is available under `/chat/threads`. For the full endpoint reference see [docs/chat-persistence.md](chat-persistence.md).

If the API server is not reachable from the browser (e.g. running the UI in dev mode without the backend), the chat UI falls back to `localStorage`. Threads created offline will be offered for import into the backend via the Migration Banner when the backend becomes available again.

