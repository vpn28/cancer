# Cancer Demo

This demo shows Cancer end-to-end on a safe local toy target created specifically for this repository.
No real malware samples, third-party vulnerable software, AFL++, Ghidra, or real LLM API key is required.

---

## 1. What the demo shows

The full Cancer research pipeline on a toy C binary:

```
Artifact → Analysis → Explain → Functions → Harness → Fuzz → Crash → Report → Agent → UI Dashboard
```

- Local binary ingestion and hash computation
- Static analysis: strings, suspicious APIs, hardening flags
- Evidence-first explanation (live or mock/fallback)
- Function extraction and risk scoring
- Harness generation (file-input and AFL++)
- Optional local fuzz campaign with the seed corpus
- Crash triage (mock or real if AFL++ runs)
- Markdown report generation
- Agent plan with approval gates
- Full UI cockpit showing all populated pages

---

## 2. Safety notes

- The demo target (`demo_parser`) is intentionally unsafe **toy code** for local Cancer demo use only.
- It must not be deployed outside a local research lab.
- It must not be used against third-party targets.
- It does not contact external services.
- It does not download third-party binaries.
- It does not require malware.
- The toy crash path (payload starting with `0x21 0x21`) triggers a controlled divide-by-zero and is documented as a demo-only behavior.
- Fuzzing is optional and explicitly opt-in (`--run-fuzz`).

---

## 3. Demo architecture

```
examples/
├── demo-target/
│   ├── demo_parser.c         — toy C parser (CANCER magic header format)
│   ├── Makefile / build.sh   — build the binary
│   ├── seeds/                — 4 seed corpus files (valid, edge, invalid)
│   └── expected/             — expected analysis evidence files
│
└── demo-workflow/
    ├── run_demo.py           — end-to-end workflow script
    ├── run_demo.sh           — shell wrapper
    ├── load_demo_workspace.py — preload UI demo data
    ├── demo_screens.md       — screen-by-screen UI walkthrough
    └── README.md
```

The toy binary format:

```
[ CANCER (6 bytes magic) ][ version (1 byte) ][ length (1 byte) ][ payload (length bytes) ]
```

---

## 4. How to build the demo target

Requires a C compiler (`gcc`, `clang`, or `cc`).

```bash
make demo-build
# or directly:
make -C examples/demo-target
```

---

## 5. How to run dry-run

Dry-run prints all planned commands without executing them. Safe to run anywhere.

```bash
make demo-dry-run
# or:
python examples/demo-workflow/run_demo.py --dry-run
```

---

## 6. How to run the full local demo

```bash
python examples/demo-workflow/run_demo.py
```

The script:
1. Builds the demo binary (skips if no compiler found).
2. Creates a temporary workspace.
3. Runs `cancer init demo`.
4. Ingests `demo_parser`.
5. Runs static analysis.
6. Prints a mock explanation (or uses LLM if configured).
7. Lists functions.
8. Generates file and AFL++ harnesses.
9. Creates an agent plan.
10. Generates a Markdown report.

### Options

| Flag | Effect |
|---|---|
| `--dry-run` | Print planned commands without executing |
| `--workspace <path>` | Use a specific workspace directory |
| `--skip-build` | Skip the demo target build step |
| `--skip-llm` | Force mock explanation mode |
| `--skip-fuzz` | Skip optional fuzzing even if AFL++ is available |
| `--run-fuzz` | Run a short local fuzz campaign if AFL++ is installed |
| `--load-sample-data` | Also run `load_demo_workspace.py` to preload UI records |
| `--reset` | Remove an existing workspace before starting |
| `--keep-workspace` | Do not delete the temp workspace after the run |

---

## 7. How to preload the demo workspace

To populate the UI with sample records without running the full pipeline:

```bash
make demo-load
# or:
python examples/demo-workflow/load_demo_workspace.py
```

This creates:
- 1 demo artifact record (ingested from `demo_parser.c` or binary)
- 1 analysis result
- 2 harness records (file, afl)
- 1 mock fuzz campaign
- 1 mock crash record (seed_edge_1.bin → SIGFPE)
- 1 Markdown report
- 1 agent plan with steps

After loading, all UI pages will show populated data.

---

## 8. How to open the UI

Start the API server:

```bash
cancer api serve
```

Then open:
- `http://127.0.0.1:8000/` — root redirect to UI
- `http://127.0.0.1:8000/ui/` — dashboard

All pages should show demo records: Dashboard, Artifacts, Analysis, Functions, Harnesses, Fuzzing, Crashes, Reports, Agent, MCP, Settings.

See [examples/demo-workflow/demo_screens.md](../examples/demo-workflow/demo_screens.md) for a screen-by-screen walkthrough.

---

## 9. Expected outputs

After loading, the UI dashboard should show:

| Counter | Value |
|---|---|
| Artifacts | ≥ 1 |
| Analyses | ≥ 1 |
| Functions | ≥ 4 |
| Harnesses | ≥ 2 |
| Campaigns | ≥ 1 |
| Crashes | ≥ 1 |
| Reports | ≥ 1 |
| Agent Plans | ≥ 1 |

---

## 10. Optional fuzzing

The demo does **not** run fuzzing by default. To enable it:

```bash
python examples/demo-workflow/run_demo.py --run-fuzz --keep-workspace
```

Requires AFL++ (`afl-fuzz`) to be installed and on PATH.

After running, import any crashes:

```bash
cancer crash import --campaign <campaign-id>
```

---

## 11. Troubleshooting

| Problem | Resolution |
|---|---|
| Demo target does not build | Install `gcc`, `clang`, or `cc` and GNU `make` |
| Explanation step fails | Use `--skip-llm` or configure an LLM provider in `.env` |
| No artifact after ingest | Check `CANCER_WORKSPACE` env var or `--workspace` flag |
| UI shows no data | Run `load_demo_workspace.py` first |
| AFL++ not found | Install AFL++ or omit `--run-fuzz` |

---

## 12. Limitations

- The demo target is a toy C program, not a real-world binary.
- Function extraction uses the lightweight extractor (no Ghidra) unless Ghidra is configured.
- The mock crash record uses a static seed; real crash deduplication requires dynamic execution.
- The demo does not cover all Cancer features (MCP, Ghidra adapter, interactive TUI) in a single run.
- Windows builds require MSVC (`cl.exe`) or a MinGW toolchain; the Makefile target uses `cc` by default.
