# Cancer Chat UI

Cancer v0.2.0 ships a chat-first research cockpit — a ChatGPT-style layout that puts the research conversation front-and-centre while keeping all advanced workflow pages accessible.

---

## 1. Layout

```
┌────────────────────────────────────────────────────────────────┐
│  Left Sidebar (260px)  │  Chat Main (flex 1)  │  Context (280px)│
│  • Thread list         │  • Message history   │  • Active artifact│
│  • New thread btn      │  • Prompt suggestions│  • Stats grid    │
│  • Search              │  • Composer          │  • Quick links   │
│  • Legacy nav links    │                      │  • Workspace info│
└────────────────────────────────────────────────────────────────┘
```

- **Route `/`** and **`/chat`** open the chat landing page.
- **Route `/chat/:threadId`** opens a specific research thread.
- Legacy workflow pages (`/artifacts`, `/reports`, `/crashes`, etc.) remain fully accessible via the sidebar shortcuts or the context panel quick links.
- On tablet (<1100px) the context panel is hidden. On mobile (<768px) the sidebar collapses behind a toggle button.

---

## 2. Research Threads

- Threads are stored in the Cancer SQLite database (`.cancer/cancer.db`) via the backend API (Phase 16).
- When the backend is unavailable, threads fall back to `localStorage` under the key `cancer_research_threads`.
- Each thread has: `id`, `title` (auto-set from first user message), `status` (`active`/`archived`), `created_at`, `updated_at`, `messages[]`, and optional linked-object IDs (`active_artifact_id`, `active_diff_id`, `active_report_id`, `active_agent_plan_id`).
- Threads persist across browser sessions and can be archived or hard-deleted. See [docs/chat-persistence.md](chat-persistence.md) for the full API reference.
- If you have existing browser-local threads, a **Migration Banner** is shown offering to import them into the backend.

---

## 3. Supported Prompts

### Slash commands

| Command | Action |
|---------|--------|
| `/analyze latest` | Run static analysis on the active artifact |
| `/explain latest` | LLM explanation (evidence-first format) |
| `/functions latest` | List high-risk functions |
| `/ghidra latest` | Run headless Ghidra decompilation |
| `/graph latest` | Show call graph |
| `/harness latest afl` | Generate AFL harness |
| `/fuzz status` | List fuzz campaigns |
| `/fuzz latest` | Create fuzz campaign (requires harness) |
| `/crashes` | List crash records |
| `/report latest` | Generate vulnerability report |
| `/diff list` | List patch diffs |
| `/diff <old-id> <new-id>` | Create a new patch diff |
| `/diff run <diff-id>` | Execute an existing diff |
| `/diff explain <diff-id>` | LLM explanation of a diff |
| `/agent latest` | Create agent research plan |
| `/settings` | Show workspace settings |
| `/help` | Show all commands |

### Natural language examples

- "Analyze latest artifact" → static analysis
- "Explain the binary" → LLM explanation
- "Show high-risk functions" → function risk list
- "Run Ghidra on latest" → Ghidra decompilation
- "Show call graph" → call graph view
- "Generate AFL harness" → harness creation
- "Create fuzz campaign" → guidance to Fuzzing page
- "Show crashes" → crash list
- "Generate report" → vulnerability report
- "Compare two artifacts" → patch diff creation
- "What should I do next?" → agent research plan

---

## 4. Tool Execution Cards

When a chat command triggers a backend API call, a **tool card** appears in the conversation showing:

- **Tool name** (e.g. "Static Analysis", "LLM Explanation")
- **Status badge**: `pending` → `running` → `completed` / `failed`
- **Input summary**: what was sent to the tool
- **Output summary**: what came back
- **Links**: direct navigation to the resulting artifact/analysis page

The spinner animates during `running` state. On failure, the error message is shown inside the card so the conversation can continue.

---

## 5. Approval Gates

Actions that **modify workspace state** or **trigger long-running tools** require explicit approval before execution:

| Intent | Requires Approval |
|--------|:-----------------:|
| Static Analysis | ✓ |
| Ghidra Decompilation | ✓ |
| Generate Harness | ✓ |
| Create Fuzz Campaign | ✓ |
| Generate Report | ✓ |
| Create Patch Diff | ✓ |
| Run Patch Diff | ✓ |
| Create Agent Plan | ✓ |
| List/Read operations | ✗ |
| LLM Explain (no write) | ✗ |

An approval card shows:
- The action name and summary
- The affected artifact/diff ID
- A safety note
- **Approve** / **Reject** buttons

Rejected actions are cancelled with no workspace changes. Approved actions execute immediately and post a tool card.

---

## 6. Context Panel

The right panel shows live workspace context:

- **Active Artifact**: link to the selected or latest artifact
- **Stats**: counts for Artifacts, Crashes, Reports, and Patch Diffs
- **Workspace path**: the configured workspace root
- **Version**: Cancer API version
- **Quick Links**: direct navigation to all legacy workflow pages

The panel is refreshed via `GET /ui/summary` on page load. It can be collapsed via the toggle button `›/‹` at the left edge of the panel.

---

## 7. Safety Behavior

Cancer enforces a strict safety policy for all chat requests. Any prompt matching blocked patterns is **immediately rejected** with a `Safety Warning` card — no API call is made.

### Blocked patterns (examples)
- "exploit", "weaponize", "weaponized"
- "payload generation", "zero day", "0day"
- "malware", "ransomware", "rootkit", "backdoor", "trojan"
- "unauthorized", "bypass auth", "bypass authentication"
- "credential theft", "steal credentials"
- "evade detection", "evasion", "persistence"
- "attack public", "attack production"
- "remote code execution payload"

### What Cancer will NOT do
- Generate exploits or weaponized payloads
- Assist with attacking real production systems
- Provide guidance on credential theft, evasion, or persistence
- Execute unauthorized access workflows

### Safe alternatives shown on block
When a request is blocked, Cancer suggests safe alternatives such as:
- Analyze a local binary for defensive research
- Review evidence from static analysis
- Generate a defensive vulnerability report
- Create a safe lab fuzzing harness
- Inspect high-risk functions

---

## 8. Evidence-First Messages

When `LLM Explanation` succeeds and structured evidence is available, Cancer renders an **Evidence Card** instead of a plain text message:

| Field | Description |
|-------|-------------|
| Hypothesis | What the binary appears to do |
| Evidence | Observations supporting the hypothesis |
| Missing Evidence | Gaps in the current analysis |
| Confidence | LLM confidence level |
| Safe Next Steps | Recommended defensive research actions |

A collapsible "Raw LLM note" section shows the unstructured text for reference.

If the LLM is not configured (no API key), Cancer falls back to deterministic static analysis summaries.

---

## 9. Limitations (v0.3.0)

| Limitation | Notes |
|-----------|-------|
| No real-time cross-tab sync | A page reload picks up threads created in other tabs |
| No streaming responses | Tool output appears when the API call completes |
| No multi-artifact context | The active artifact is one ID per thread |
| Fuzz campaign creation requires a harness ID | Must generate a harness first via `/harness` |
| Crash import via chat shows navigation guidance only | Use the `/crashes` page for direct import |
| LLM responses require a valid API key | Deterministic fallback is used otherwise |
| Ghidra requires the `ghidra_path` setting to be configured | API returns a clear error if absent |
| AFL++ requires `afl_path` to be configured | API returns a clear error if absent |
| All messages for a thread loaded at once | No server-side pagination yet |
