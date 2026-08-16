# Installation

Prerequisites: Python 3.11+, pip, and optional Docker for containerized runs.

1. Clone the repository.

```bash
git clone <repo>
cd cancer
```

2. Create a virtual environment and install the package.

```bash
python -m venv .venv
.venv\Scripts\activate  # Windows
python -m pip install -e .
```

3. Install development tools when you want tests, linting, or builds.

```bash
python -m pip install -e .[dev]
```

4. Copy `.env.example` to `.env` if you need to override workspace, database, or LLM settings.

5. Verify the install.

```bash
cancer --help
cancer version
```

6. Run the smoke tests.

```bash
python scripts/smoke_tests.py
```

## UI setup

Cancer ships a React + Vite frontend under apps/web/cancer-ui.

Install UI dependencies:

```bash
make ui-install
```

Run frontend dev server:

```bash
make ui-dev
```

Build production UI bundle:

```bash
make ui-build
```

Run dependency audit:

```bash
make ui-audit
```

## Go runner (optional)

The optional Go subprocess supervisor requires Go 1.21 or later. Download from [https://go.dev/dl/](https://go.dev/dl/).

Build the binary:

```bash
make runner-build
# Writes bin/cancer-runner (or bin/cancer-runner.exe on Windows)
```

Then enable it in your `.env`:

```dotenv
CANCER_RUNNER_ENABLED=true
CANCER_RUNNER_PATH=/path/to/bin/cancer-runner
```

Check availability:

```bash
cancer runner check
```

The runner is entirely optional. When it is not installed, Cancer uses Python's subprocess runner without any change in behaviour. See [docs/go-runner.md](go-runner.md) for full details.

