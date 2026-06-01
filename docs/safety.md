# Cancer Safety

Cancer is designed for authorized defensive research in local or lab-controlled workspaces.

## Allowed

- Ingesting local artifacts.
- Static analysis and evidence-first explanation.
- Function review and risk ranking.
- Harness generation for local testing.
- Fuzzing in an authorized workspace.
- Crash triage and reporting.
- MCP and agent workflows that stay workspace-scoped and approval-gated.

## Not allowed

- Exploit generation.
- Weaponized payloads.
- Stealth or evasion.
- Credential theft.
- Persistence.
- Malware deployment.
- Unauthorized access workflows.

## Operational rules

- Keep all work inside the local `.cancer/` workspace.
- Approve gated actions explicitly.
- Treat missing tools as degraded capability, not a reason to broaden scope.
- Keep LLM output evidence-first and safe-next-step oriented.
