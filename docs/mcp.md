# Cancer MCP Server

Cancer exposes a thin MCP-compatible stdio server for AI IDEs and agent clients. The server wraps the existing Cancer services and keeps the workflow local to the authorized workspace.

## Start the server

Run the server from the workspace root:

```bash
cancer mcp serve
```

The server speaks JSON-RPC over stdio and publishes the Cancer tools required by the Phase 10 plan.

## Response shape

Cancer MCP tools return a structured payload:

```json
{
  "ok": true,
  "tool": "cancer_project_list",
  "approval_required": false,
  "data": {},
  "warnings": [],
  "safe_next_steps": []
}
```

Blocked/unsupported requests include `blocked: true` and a clear `reason` field.

## Client configuration example

Example configuration for an MCP-compatible client that launches Cancer locally:

```json
{
  "mcpServers": {
    "cancer": {
      "command": "cancer",
      "args": ["mcp", "serve"],
      "cwd": "E:/dev/cancer"
    }
  }
}
```

If your client does not support `cwd`, start the client from the workspace root so Cancer can find the `.cancer/` workspace state.

## Tool approval model

Read-only tools are marked with `readOnlyHint` in tool metadata.

The Ghidra read-only tools are `cancer_ghidra_check` and `cancer_get_decompiled_function`.

Approval-required tools are marked with `approvalRequired` in tool metadata:

- `cancer_artifact_ingest`
- `cancer_analyze_static`
- `cancer_generate_harness`
- `cancer_create_fuzz_campaign`
- `cancer_generate_report`
- `cancer_ghidra_analyze`

## Exposed tools

- `cancer_project_list`
- `cancer_artifact_ingest`
- `cancer_artifact_profile`
- `cancer_analyze_static`
- `cancer_list_functions`
- `cancer_explain_artifact`
- `cancer_explain_function`
- `cancer_ghidra_check`
- `cancer_ghidra_analyze`
- `cancer_get_decompiled_function`
- `cancer_generate_harness`
- `cancer_create_fuzz_campaign`
- `cancer_get_fuzz_status`
- `cancer_list_crashes`
- `cancer_explain_crash`
- `cancer_generate_report`

## Safety notes

The server does not expose exploit generation, stealth, evasion, persistence, credential theft, or public-target attack workflows. Fuzzing-related actions remain workspace-scoped and require approval.