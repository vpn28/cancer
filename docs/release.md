# Release checklist

1. Bump the single source of truth in `cancer/version.py`.
2. Confirm `pyproject.toml` still points at the package version source.
3. Run the full test suite: `make test`.
4. Run smoke tests: `make smoke` or `python scripts/smoke_tests.py`.
5. Build the package: `make build` or `python -m build`.
6. Build the Docker image: `make docker-build`.
7. Verify the CLI: `cancer --help`, `cancer version`, and `cancer init demo`.
8. Verify the API: `cancer api serve` and `curl http://localhost:8000/health`.
9. Verify the UI: open `/` or `/ui/` after the API starts.
10. Verify docs are accurate and `.env.example` does not contain secrets.
11. Tag the release: `git tag -a vX.Y.Z -m "Release X.Y.Z"` and push tags.
