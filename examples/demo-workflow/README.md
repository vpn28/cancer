# Demo Workflow

This workflow demonstrates Cancer end-to-end on a safe local toy target.

## What it does

1. Builds the demo target.
2. Initializes a fresh Cancer workspace.
3. Ingests the demo binary.
4. Runs static analysis and evidence-first explanation.
5. Lists functions.
6. Generates harness templates.
7. Creates an agent plan.
8. Optionally creates a fuzz campaign and runs it only if AFL++ is installed.
9. Generates a report.

## Safety

- The demo target is intentionally unsafe toy code for validating Cancer’s local analysis workflow.
- It is not intended for deployment.
- It must not be used against third-party targets.

## Run

```bash
python examples/demo-workflow/run_demo.py
```

Dry-run:

```bash
python examples/demo-workflow/run_demo.py --dry-run
```

If `AFL++` is missing, fuzzing steps are skipped.
If no LLM API key is configured, the workflow uses a mock explanation mode.