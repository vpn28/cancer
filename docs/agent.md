# Cancer Agent Mode

Cancer Agent Mode creates transparent, evidence-first plans for authorized binary research work. It is designed to keep the researcher in control and stop before any gated operation.

## Start

Create a plan for an artifact:

```bash
cancer agent plan --artifact <artifact-id>
```

Show the current plan state:

```bash
cancer agent show <plan-id>
```

Run the plan until the next approval gate or completion:

```bash
cancer agent run <plan-id>
```

Approve or reject a gated step:

```bash
cancer agent approve <step-id>
cancer agent reject <step-id>
```

## Default workflow

The default plan is conservative and deterministic. It will:

1. Profile the artifact.
2. Run static analysis.
3. Extract suspicious APIs and interesting strings.
4. Render an evidence-first explanation.
5. List high-risk functions.
6. Explain the top-risk functions.
7. Suggest a safe harness type.
8. Stop before harness generation until approval.
9. Stop before fuzz campaign creation until approval.
10. Stop before starting fuzzing until approval.
11. List and explain crash evidence if present.
12. Stop before report generation until approval.

Each step is persisted with status, logs, input, output, and approval state for auditability.

## Safety model

Agent Mode does not attempt exploit generation, stealth, credential theft, or public target actions. Approval gates remain visible in the CLI, API, and UI so every sensitive step is explicit.

Plans and step logs are stored under the workspace `.cancer/` directory and in SQLite-backed metadata.

Blocked or rejected steps remain visible and do not auto-bypass approval gates.

## UI

Open the agent page at `/ui/agents/` to create plans, inspect step logs, and approve or reject gated actions.