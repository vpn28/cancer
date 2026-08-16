# Chat Persistence

Phase 16 adds backend-persisted research threads and chat messages stored in SQLite via SQLModel.

## Overview

Previously, chat threads lived only in browser `localStorage`. This limited capacity, prevented cross-browser access, and made threads ephemeral. Phase 16 moves the primary store to the Cancer SQLite database (`.cancer/cancer.db`) while keeping `localStorage` as a write-through cache for offline fallback.

## Data model

Three new SQLModel tables are created automatically when the database is initialised:

| Table | Description |
|---|---|
| `researchthread` | One row per research thread. Tracks title, status, linked artifact/diff/report/plan IDs, summary, and timestamps. |
| `chatmessage` | Individual messages within a thread. Stores role, kind, content, optional structured JSON payload, and a linked-object reference. |
| `toolexecutionrecord` | Records tool invocations triggered from a thread. Tracks input/output JSON, approval state, and execution status. |

### Thread statuses
`active` | `archived`

### Message roles
`user` | `assistant` | `system` | `tool`

### Message kinds
`user_message` | `assistant_message` | `tool_call` | `tool_result` | `approval_request` | `safety_warning` | `evidence_summary` | `error`

### Tool record statuses
`pending` | `running` | `completed` | `failed` | `blocked` | `approval_required`

## API endpoints

All endpoints are under the `/chat` prefix.

### Threads

| Method | Path | Description |
|---|---|---|
| `POST` | `/chat/threads` | Create thread |
| `GET` | `/chat/threads` | List active threads (add `?includeArchived=true` to include archived, `?search=…` to filter) |
| `GET` | `/chat/threads/{id}` | Get thread with `message_count` |
| `PATCH` | `/chat/threads/{id}` | Update title, summary, active linked object IDs |
| `POST` | `/chat/threads/{id}/archive` | Archive thread |
| `DELETE` | `/chat/threads/{id}` | Hard-delete thread and all its messages and tool records |

### Messages

| Method | Path | Description |
|---|---|---|
| `POST` | `/chat/threads/{id}/messages` | Add single message |
| `GET` | `/chat/threads/{id}/messages` | List messages (chronological) |
| `GET` | `/chat/messages/{id}` | Get message by ID |
| `POST` | `/chat/threads/{id}/append` | Batch-append messages in a single transaction |

### Tool records

| Method | Path | Description |
|---|---|---|
| `POST` | `/chat/threads/{id}/tool-records` | Create tool execution record |
| `PATCH` | `/chat/tool-records/{id}` | Update status, output, error, linked object |
| `GET` | `/chat/threads/{id}/tool-records` | List tool records for a thread |

## UI behaviour

On mount, `useChatStore` calls `GET /chat/threads` and hydrates local state with messages loaded from the backend. If the API is unavailable (backend not running), it falls back to `localStorage`.

All mutations (`createThread`, `addMessage`, `deleteThread`, `setActiveArtifact`) hit the backend first and keep `localStorage` in sync as a write-through cache.

The store exports `backendAvailable: boolean` so components can react to connectivity status.

## localStorage fallback

When the backend API returns an error on mount, all data is loaded from `localStorage` key `cancer_research_threads`. Mutations in offline mode only update `localStorage`. Once the backend becomes available (on next page load), threads will be reloaded from the server.

## Importing local threads (migration banner)

When the backend is available and `localStorage` contains threads that have not yet been imported, a `MigrationBanner` is shown at the top of the chat UI. Clicking **Import local threads** creates each thread on the backend, appends its messages via the batch `append` endpoint, then removes the `localStorage` key and reloads.

Dismissal is remembered in `cancer_migration_dismissed` (`localStorage`).

## Linked research objects

Messages and tool records can reference a related Cancer object via `linked_object_type` (e.g. `"artifact"`, `"diff"`, `"report"`) and `linked_object_id`. Threads store up to four active-context pointers:

- `active_artifact_id`
- `active_diff_id`
- `active_report_id`
- `active_agent_plan_id`

These are updated via `PATCH /chat/threads/{id}` and `setActiveArtifact` in the store.

## Auto-titling

When the first `user` message is added to a thread whose title is still `"New Research Thread"`, the backend and the UI both derive a title from the first 48 characters of the message content.

## Safety and privacy notes

- No offensive capabilities are added by this feature. The chat store only persists message text and metadata.
- Sensitive information typed in chat is stored in `.cancer/cancer.db` in the workspace directory. Treat the workspace the same as source code.
- The `pendingIntent` field on approval-request messages is never persisted (frontend-only).

## Limitations

- No real-time sync across browser tabs (a full page reload will pick up changes from other tabs).
- Thread and message IDs are UUIDs; there is no incremental pagination yet (all messages for a thread are loaded at once).
- No server-side message editing (use `updateMessage` locally for approval status patches).
