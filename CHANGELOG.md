# Changelog

All notable changes to Cancer are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.0] — 2026-05-29

### Added

- **Chat-first Web UI** — ChatGPT-style research cockpit at `/` with three-column layout (sidebar / message thread / context panel), evidence-first tool cards, approval gates, and safety warning cards.
- **Research threads** — persistent, browser-local chat sessions with timestamps, search, and a 50-thread cap.
- **Interactive CLI** (`cancer chat`) — terminal research cockpit with slash commands, natural-language routing, approval gates, and deterministic fallbacks when LLM is disabled.
- **Modern React/Vite/TypeScript frontend** — React 18, Vite 5, Tailwind CSS, TypeScript strict mode, no TanStack dependencies.
- **Evidence-first tool cards** — every tool execution in the chat UI renders a structured card with status, linked artifacts, risk scores, and SPA navigation links.
- **Approval gates in chat UI** — mutating or long-running actions (analysis, harness generation, Ghidra enrichment, report generation, agent planning, diff creation/run) require explicit user confirmation before execution.
- **MCP Server** (`cancer mcp serve`) — thin stdio MCP-compatible server for AI IDE and agent clients.
- **Agent Mode** — transparent, step-by-step plan execution with per-step approval gates. Plans and execution logs stored in the workspace database.
- **Ghidra Adapter** — optional headless Ghidra enrichment for richer function names, callers/callees, xrefs, and decompiled previews. Enrichment only; never required for the base workflow.
- **Decompiled function context** — Ghidra-exported decompilation previews surfaced in function detail and explanation views.
- **Call Graph Visualization** — function call graph rendering in the UI at `/ui/artifacts/:id`.
- **Cross-references (Xrefs) view** — function-level xref browser in the UI.
- **Go Runner** — lightweight subprocess supervisor (`go/cancer-runner`) for isolated AFL++ execution.
- **Advanced Patch Diffing** (Phase 14) — three-layer function matching (name / signature / body hash), composite risk scoring, root-cause candidate ranking, LLM-powered diff explanations, and diff reports. See [docs/patch-diffing.md](docs/patch-diffing.md).
- **Demo Dataset and Demo Workflow** — fully local walkthrough with a toy C target under `examples/demo-target` and `examples/demo-workflow/run_demo.py`. Dry-run mode available.
- **Report generation improvements** — Markdown-first reports with per-artifact, per-crash, and per-finding modes.
- **UI summary endpoint** (`GET /ui/summary`) — single fetch for context panel data (version, workspace, stats).
- **Chat documentation** — `docs/chat-ui.md` with full prompt reference, approval gate table, slash commands, safety policy, and known limitations.

### Changed

- **UI is now chat-first by default** — `/` opens the research chat cockpit (was the dashboard in v0.1.0).
- **Home route** routes to `<ChatPage />` directly; legacy workflow pages remain accessible under their original paths.
- **Settings visibility** improved — version, workspace path, and stats visible in the context panel on every chat page.
- **Safety and approval UX improved** — blocked prompts render a structured safety card with safe alternatives; approval cards show the action type, arguments, and risk level before confirmation.
- **Frontend dependency policy tightened** — no TanStack packages; minimal runtime dependency footprint enforced via `scripts/check-no-tanstack.mjs`.
- **`cancer version`** now reads from the single source of truth in `cancer/version.py`.

### Fixed

- Chat router natural-language diff explanation now correctly routes to `explain_diff` intent.
- Ghidra xrefs parser no longer crashes on empty xref sections.
- Go runner Windows timeout test no longer fails due to platform process-kill differences.
- Chat UI: `create_fuzz_campaign`, `import_crashes`, `create_diff`, and `run_diff` intents no longer fall through to the unknown-intent handler.
- Composer double-submit prevented by `processing` state guard; send button and textarea are disabled while a tool is running.
- Internal tool-card navigation uses React Router `<Link>` instead of `<a href>` — no full page reload on navigation within the SPA.
- `LLMNoteRead.rendered_text` used consistently (was `note_text` in two locations).
- `chatStore.ts` discriminated union spread cast resolved TypeScript error.

### Security

- **Approval gates** required for all mutating or long-running chat actions; no action executes without explicit user confirmation.
- **Unsafe workflow blocking** — requests for exploit generation, weaponized payloads, stealth, persistence, malware deployment, or unauthorized access are blocked in both the chat UI and interactive CLI; a structured safety card with safe alternatives is shown.
- **No TanStack dependency** enforced; CI-ready check script included.
- **Minimal frontend dependency policy** — runtime bundle contains only React, React DOM, React Router, and Tailwind CSS utilities.
- **LLM/Ghidra/Go Runner fallback behavior** — missing optional integrations degrade gracefully with clear configuration error messages; core workflows remain functional without them.
- **No exploit generation or public-target attack workflows** are present or supported anywhere in the codebase.

### Known Limitations

- Chat thread persistence is browser-local only (localStorage). Server-side persistence is a v0.3.0 roadmap item.
- No streaming tool output yet — full API response is required before the tool card renders.
- Fuzz campaign creation from the chat UI may guide users to the web UI page when a harness ID is required; multi-step parameter collection is a future enhancement.
- Ghidra is optional and must be configured locally; the base research workflow does not require it.
- AFL++ is optional and required only for real fuzz campaigns; the campaign management UI works without it.
- Patch diffing is heuristic and is not proof of exploitability.
- `npm audit` reports two moderate-severity dev-only vulnerabilities in esbuild ≤ 0.24.2 via Vite ≤ 6.4.1. These affect only the dev server (`npm run dev`), not the production build output. Remediation requires upgrading to Vite 8 (a breaking change); this is deferred to a future release. See [Dependency Review](#dependency-review) in `docs/release-v0.2.0.md`.

---

## [0.1.0] — 2025

### Added

- Initial Cancer platform: CLI (`cancer`), FastAPI API, SQLite-backed project metadata, local `.cancer/` workspace.
- Artifact ingestion, listing, and detail views (Phase 2).
- Lightweight static analysis: strings, imports, hardening checks (Phase 3).
- Evidence-first LLM explanations with cached notes (Phase 4).
- Function extraction, risk scoring, and function-level explanations (Phase 5).
- Safe fuzzing harness generation with file and network templates (Phase 6).
- Fuzz campaign management with local AFL++ runner (Phase 7).
- Crash triage import, deduplication, and LLM crash explanations (Phase 8).
- Evidence-first findings and Markdown report generation (Phase 9).
- MCP-compatible stdio server (Phase 10).
- Agent mode with transparent step execution and approval gates (Phase 11).
- Interactive terminal cockpit (`cancer chat`, `cancer interactive`) (Phase 12).
- Optional Ghidra headless enrichment adapter (Phase 13).

---

[0.2.0]: https://github.com/cancer-research/cancer/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/cancer-research/cancer/releases/tag/v0.1.0
