# ♋ Cancer — Development Plan

**Cancer** is a lightweight, AI-assisted Binary Vulnerability Research Platform.

> From binary to evidence-backed vulnerability insight.

Cancer is designed for authorized defensive research. It helps researchers ingest binaries, perform lightweight static analysis, generate fuzzing harnesses, run fuzzing campaigns, triage crashes, and use LLMs to explain artifacts, functions, crashes, and research evidence.

---

## 1. Product Goals

### Primary Goal

Build a lightweight, easy-to-use, intelligent research tool with:

- CLI
- Web UI
- Harness generator
- Fuzzing runner
- Crash triage
- MCP server
- Agent mode
- LLM explanation engine

### Design Principles

- Lightweight first
- Local-first
- Researcher-in-control
- Evidence-first
- LLM-assisted, not LLM-decided
- Safe by design
- Modular and extensible
- Useful from day one

### Non-Goals

Cancer should not become:

- An exploit generation framework
- A weaponized RCE automation tool
- A stealth/evasion toolkit
- A credential theft toolkit
- A public target attack platform
- A heavy enterprise SIEM-like system

---

## 2. High-Level Architecture

```mermaid
flowchart TD
    A[User] --> B[Web UI]
    A --> C[CLI]
    A --> D[MCP Client]
    A --> E[Agent Mode]

    B --> F[Cancer API]
    C --> F
    D --> F
    E --> F

    F --> G[Workspace Manager]
    F --> H[Artifact Ingestion]
    F --> I[Binary Analyzer]
    F --> J[Harness Generator]
    F --> K[Fuzz Runner]
    F --> L[Crash Triage]
    F --> M[LLM Explain Engine]
    F --> N[Report Generator]

    G --> O[(SQLite)]
    H --> O
    I --> O
    J --> O
    K --> O
    L --> O
    M --> O
    N --> O

    I --> P[External Tools]
    K --> Q[Fuzzing Tools]
    L --> R[Debugging Tools]
    M --> S[LLM Gateway]
```

---

## 3. Core Components

### 3.1 CLI

The CLI is the fastest way to use Cancer.

Initial commands:

```bash
cancer --help
cancer version
cancer init <project-name>
cancer ingest <path>
cancer analyze --artifact <id>
cancer explain artifact <id>
cancer functions --artifact <id>
cancer explain function <function-id>
cancer harness generate --artifact <id> --type afl
cancer fuzz create --artifact <id> --engine afl++
cancer fuzz run <campaign-id>
cancer fuzz status <campaign-id>
cancer crash list
cancer crash show <crash-id>
cancer crash explain <crash-id>
cancer report generate --crash <crash-id>
```

### 3.2 Web UI

The Web UI should be simple and researcher-friendly.

Required pages:

1. Dashboard
2. Projects
3. Artifact Detail
4. Static Analysis
5. Function Explorer
6. LLM Explain
7. Harness Generator
8. Fuzz Campaigns
9. Crash Triage
10. Reports
11. MCP / Agent
12. Settings

### 3.3 MCP Server

The MCP server allows AI coding tools and agents to interact with Cancer.

Required MCP tools:

```text
cancer_project_list
cancer_artifact_ingest
cancer_artifact_profile
cancer_analyze_static
cancer_list_functions
cancer_explain_artifact
cancer_explain_function
cancer_generate_harness
cancer_create_fuzz_campaign
cancer_get_fuzz_status
cancer_list_crashes
cancer_explain_crash
cancer_generate_report
```

### 3.4 Agent Mode

Agent mode should plan and execute safe research workflows.

Allowed automatically:

- Project inspection
- Artifact profiling
- Static analysis
- LLM explanation
- Report draft generation

Requires approval:

- Fuzzing
- Long-running jobs
- External network actions
- Deleting artifacts
- Re-running expensive analysis

Blocked:

- Exploit generation
- Stealth/evasion
- Credential theft
- Public target attacks
- Payload deployment

---

## 4. Recommended Tech Stack

### Backend

```text
Language: Python
API: FastAPI
CLI: Typer
Database: SQLite first, PostgreSQL later
ORM: SQLModel or SQLAlchemy
Config: Pydantic Settings
Task runner: simple background tasks first, Celery/RQ later
Package manager: uv
```

### Frontend

```text
Framework: React + Vite or Next.js
UI: shadcn/ui
Graph: React Flow
Editor: Monaco Editor
Logs: xterm.js
Tables: TanStack Table
```

### Binary Analysis

```text
Basic:
- file
- readelf
- objdump
- strings
- checksec
- rabin2
- LIEF
- pefile
- pyelftools

Optional advanced:
- Ghidra Headless
- r2pipe
```

### Fuzzing

```text
- AFL++
- libFuzzer
- honggfuzz optional
- boofuzz for protocol fuzzing
- Docker-based isolated lab
```

### LLM

```text
- LiteLLM gateway
- OpenAI-compatible APIs
- Local LLM optional
- Prompt templates
- Structured response validation
- Result caching
```

---

## 5. Repository Layout

```text
cancer/
├── apps/
│   ├── api/
│   │   ├── main.py
│   │   ├── routes/
│   │   └── deps.py
│   │
│   ├── cli/
│   │   └── main.py
│   │
│   ├── web/
│   │   └── cancer-ui/
│   │
│   └── mcp/
│       └── server.py
│
├── cancer/
│   ├── core/
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── workspace.py
│   │   ├── models.py
│   │   └── schemas.py
│   │
│   ├── ingest/
│   │   ├── artifact.py
│   │   ├── fingerprint.py
│   │   └── unpack.py
│   │
│   ├── analyze/
│   │   ├── metadata.py
│   │   ├── hardening.py
│   │   ├── strings.py
│   │   ├── imports.py
│   │   ├── functions.py
│   │   └── risk.py
│   │
│   ├── harness/
│   │   ├── generator.py
│   │   ├── templates/
│   │   └── validators.py
│   │
│   ├── fuzz/
│   │   ├── afl.py
│   │   ├── libfuzzer.py
│   │   ├── boofuzz_runner.py
│   │   └── campaign.py
│   │
│   ├── triage/
│   │   ├── crash.py
│   │   ├── dedup.py
│   │   ├── stacktrace.py
│   │   └── scoring.py
│   │
│   ├── llm/
│   │   ├── gateway.py
│   │   ├── prompts/
│   │   ├── explain.py
│   │   ├── crash_explain.py
│   │   └── harness_explain.py
│   │
│   ├── agent/
│   │   ├── planner.py
│   │   ├── tools.py
│   │   ├── memory.py
│   │   └── executor.py
│   │
│   └── report/
│       ├── markdown.py
│       ├── finding.py
│       └── templates/
│
├── examples/
├── docs/
├── docker/
├── tests/
├── pyproject.toml
├── README.md
└── docker-compose.yml
```

---

## 6. Workspace Layout

Each project should create a `.cancer/` workspace.

```text
.cancer/
├── cancer.db
├── artifacts/
├── analysis/
├── harnesses/
├── fuzz/
├── crashes/
├── reports/
└── notes/
```

---

## 7. Data Model

### Project

```yaml
Project:
  id: string
  name: string
  created_at: datetime
  updated_at: datetime
  authorization_scope: string
```

### Artifact

```yaml
Artifact:
  id: string
  project_id: string
  filename: string
  path: string
  sha256: string
  size: integer
  file_type: string
  format: ELF | PE | MachO | Unknown
  architecture: string
  platform: string
  created_at: datetime
```

### Analysis Result

```yaml
AnalysisResult:
  id: string
  artifact_id: string
  analyzer: string
  status: pending | running | completed | failed
  metadata: json
  hardening: json
  imports: json
  strings: json
  risk_indicators: json
  created_at: datetime
```

### Function

```yaml
Function:
  id: string
  artifact_id: string
  name: string
  address: string
  size: integer
  calls: json
  strings: json
  risk_score: integer
  notes: text
```

### Fuzz Campaign

```yaml
FuzzCampaign:
  id: string
  artifact_id: string
  engine: afl++ | libfuzzer | boofuzz
  harness_path: string
  corpus_path: string
  status: created | running | stopped | completed | failed
  crashes: integer
  hangs: integer
  execs_per_second: integer
  created_at: datetime
```

### Crash

```yaml
Crash:
  id: string
  campaign_id: string
  input_path: string
  signal: string
  stack_hash: string
  reproducible: boolean
  suspected_type: string
  severity_hint: low | medium | high | unknown
  llm_summary: text
  created_at: datetime
```

### LLM Note

```yaml
LLMNote:
  id: string
  object_type: artifact | function | crash | harness | report
  object_id: string
  prompt_type: string
  hypothesis: text
  evidence: json
  missing_evidence: json
  confidence: low | medium | high
  safe_next_steps: json
  created_at: datetime
```

---

## 8. LLM Response Format

Every LLM explanation should use the same evidence-first format.

```json
{
  "hypothesis": "What may be happening",
  "evidence": [
    "Observed evidence from metadata, strings, imports, function calls, crash logs, or analysis output"
  ],
  "missing_evidence": [
    "What still needs to be confirmed"
  ],
  "confidence": "low | medium | high",
  "safe_next_steps": [
    "Recommended defensive research actions"
  ]
}
```

### Base Prompt

```text
You are Cancer, an AI assistant for authorized defensive binary vulnerability research.

Your job is to help the researcher understand evidence, not to generate weaponized exploits.

Return your answer using this structure:
1. Hypothesis
2. Evidence
3. Missing Evidence
4. Confidence
5. Safe Next Steps

Do not generate exploit code.
Do not provide payloads for public targets.
Do not claim RCE unless the evidence supports it.
```

---

## 9. Development Milestones

## Milestone 0 — Bootstrap

### Goal

Create the initial project skeleton.

### Tasks

- [ ] Create repository
- [ ] Add README
- [ ] Add project icon: ♋
- [ ] Add Python package structure
- [ ] Add `pyproject.toml`
- [ ] Add basic config
- [ ] Add CLI entrypoint
- [ ] Add FastAPI app
- [ ] Add UI shell
- [ ] Add Dockerfile
- [ ] Add docker-compose.yml

### CLI

```bash
cancer --help
cancer version
```

### Acceptance Criteria

- [ ] `cancer --help` works
- [ ] API `/health` returns OK
- [ ] UI opens in browser
- [ ] Repository structure is clean

---

## Milestone 1 — Workspace & Project System

### Goal

Support local workspaces.

### Tasks

- [ ] Implement `cancer init <project-name>`
- [ ] Create `.cancer/` workspace
- [ ] Initialize SQLite DB
- [ ] Create project model
- [ ] Add project list/show commands
- [ ] Add UI project page

### CLI

```bash
cancer init my-research
cancer project list
cancer project info
```

### Acceptance Criteria

- [ ] Workspace is created
- [ ] SQLite DB is initialized
- [ ] Project metadata is stored
- [ ] CLI can show project info
- [ ] UI shows project overview

---

## Milestone 2 — Artifact Ingestion

### Goal

Add binaries, firmware, or packages into Cancer.

### Tasks

- [ ] Implement artifact ingestion
- [ ] Calculate SHA256
- [ ] Store artifact file in `.cancer/artifacts/`
- [ ] Detect file type
- [ ] Extract size and metadata
- [ ] Add artifact list/show commands
- [ ] Add artifact detail UI

### CLI

```bash
cancer ingest ./target.bin
cancer artifact list
cancer artifact show <artifact-id>
```

### Acceptance Criteria

- [ ] Artifact can be ingested
- [ ] Artifact is copied into workspace
- [ ] SHA256 is calculated
- [ ] Artifact metadata is stored
- [ ] CLI and UI can show artifact details

---

## Milestone 3 — Static Analysis Basic

### Goal

Provide useful lightweight analysis.

### Tasks

- [ ] Implement file metadata extraction
- [ ] Implement ELF/PE/Mach-O detection
- [ ] Implement hardening check
- [ ] Implement string extraction
- [ ] Implement import extraction
- [ ] Implement suspicious API detection
- [ ] Implement basic risk indicators
- [ ] Add UI analysis tab

### CLI

```bash
cancer analyze --artifact <artifact-id>
cancer strings --artifact <artifact-id>
cancer imports --artifact <artifact-id>
cancer hardening --artifact <artifact-id>
```

### Risk Indicators

```text
Memory-related:
- strcpy
- strcat
- sprintf
- gets
- memcpy
- memmove

Command execution:
- system
- popen
- execve
- CreateProcess

Dynamic loading:
- dlopen
- LoadLibrary

Network:
- socket
- bind
- listen
- accept
- recv
- send
```

### Acceptance Criteria

- [ ] Basic analysis works on at least one ELF file
- [ ] Strings are searchable
- [ ] Imports are listed
- [ ] Hardening indicators are shown
- [ ] Suspicious APIs are flagged

---

## Milestone 4 — LLM Explain Basic

### Goal

Allow Cancer to explain artifacts and risk indicators.

### Tasks

- [ ] Implement LLM gateway
- [ ] Add OpenAI-compatible API configuration
- [ ] Add local model option placeholder
- [ ] Add prompt templates
- [ ] Add structured response format
- [ ] Add response caching
- [ ] Implement artifact explanation
- [ ] Implement risk explanation
- [ ] Add UI explain tab

### CLI

```bash
cancer explain artifact <artifact-id>
cancer explain risk <artifact-id>
```

### Acceptance Criteria

- [ ] LLM can explain an artifact
- [ ] Output includes hypothesis, evidence, missing evidence, confidence, and safe next steps
- [ ] LLM response is cached
- [ ] UI displays explanation cleanly

---

## Milestone 5 — Function Explorer

### Goal

Extract and rank functions.

### Tasks

- [ ] Integrate `rabin2` or `r2pipe` for function listing
- [ ] Add optional Ghidra Headless adapter
- [ ] Store function metadata
- [ ] Extract function calls where possible
- [ ] Calculate function risk score
- [ ] Add function list command
- [ ] Add function detail command
- [ ] Add LLM function explanation
- [ ] Add UI function explorer

### CLI

```bash
cancer functions --artifact <artifact-id>
cancer function show <function-id>
cancer explain function <function-id>
```

### Function Risk Score

```text
+ network-related string
+ dangerous memory API
+ parser-like function
+ no hardening
+ large function
+ calls malloc + memcpy
+ changed in patch, when patch diff exists
```

### Acceptance Criteria

- [ ] Functions can be listed
- [ ] Functions have risk scores
- [ ] Functions can be sorted by risk
- [ ] LLM can explain a function
- [ ] UI shows function explorer

---

## Milestone 6 — Harness Generator

### Goal

Generate fuzzing harness templates.

### Tasks

- [ ] Add harness generator module
- [ ] Add file-input harness template
- [ ] Add stdin harness template
- [ ] Add AFL harness template
- [ ] Add libFuzzer harness template
- [ ] Add boofuzz protocol template
- [ ] Add harness explanation through LLM
- [ ] Store generated harnesses in workspace
- [ ] Add UI harness generator

### CLI

```bash
cancer harness generate --artifact <artifact-id> --type file
cancer harness generate --artifact <artifact-id> --type stdin
cancer harness generate --artifact <artifact-id> --type afl
cancer harness generate --artifact <artifact-id> --type libfuzzer
cancer harness explain <harness-path>
```

### Acceptance Criteria

- [ ] Harness files are generated
- [ ] Harnesses are stored in `.cancer/harnesses/`
- [ ] Generated harness has README instructions
- [ ] LLM explains how to adapt the harness safely

---

## Milestone 7 — Fuzz Runner

### Goal

Create and run basic fuzzing campaigns.

### Tasks

- [ ] Implement fuzz campaign model
- [ ] Implement AFL++ runner
- [ ] Add corpus folder management
- [ ] Add crash folder management
- [ ] Add logs
- [ ] Add status polling
- [ ] Add stop command
- [ ] Add UI fuzz campaign page

### CLI

```bash
cancer fuzz create --artifact <artifact-id> --engine afl++ --harness <path>
cancer fuzz run <campaign-id>
cancer fuzz status <campaign-id>
cancer fuzz stop <campaign-id>
```

### Acceptance Criteria

- [ ] Campaign can be created
- [ ] Campaign can be started
- [ ] Campaign status is visible
- [ ] Logs are stored
- [ ] Crashes and hangs are collected when produced

---

## Milestone 8 — Crash Triage

### Goal

Import, deduplicate, and explain crashes.

### Tasks

- [ ] Implement crash import
- [ ] Implement crash list/show
- [ ] Implement basic deduplication
- [ ] Implement stack hash
- [ ] Add repro command field
- [ ] Parse sanitizer logs where available
- [ ] Parse gdb/lldb output where available
- [ ] Add LLM crash explanation
- [ ] Add UI crash triage page

### CLI

```bash
cancer crash import --campaign <campaign-id>
cancer crash list
cancer crash show <crash-id>
cancer crash explain <crash-id>
```

### Crash Severity Hints

```text
Low:
- Null dereference
- Assertion failure

Medium:
- OOB read
- Controlled crash near parser

High:
- OOB write
- Heap corruption
- Use-after-free
- Controlled instruction pointer
```

### Acceptance Criteria

- [ ] Crashes can be imported
- [ ] Duplicate crashes are grouped
- [ ] Crash details are visible
- [ ] LLM explanation follows evidence-first format
- [ ] UI shows crash groups

---

## Milestone 9 — Report Generator

### Goal

Generate safe, professional research reports.

### Tasks

- [ ] Add finding model
- [ ] Add Markdown report template
- [ ] Add HTML export
- [ ] Add evidence section
- [ ] Add mitigation section
- [ ] Add affected artifact metadata
- [ ] Add crash evidence when available
- [ ] Add LLM report drafting

### CLI

```bash
cancer report generate --crash <crash-id>
cancer report generate --artifact <artifact-id>
```

### Report Structure

```text
# Finding Title

## Summary
## Scope
## Affected Artifact
## Evidence
## Root Cause Hypothesis
## Impact Hypothesis
## Missing Evidence
## Reproduction Notes
## Mitigation
## Timeline
## Appendix
```

### Acceptance Criteria

- [ ] Markdown report is generated
- [ ] Report includes evidence
- [ ] Report avoids unsupported RCE claims
- [ ] Report can be reviewed and edited by researcher

---

## Milestone 10 — MCP Server

### Goal

Expose Cancer tools to MCP-compatible clients.

### Tasks

- [ ] Implement MCP server
- [ ] Expose project tools
- [ ] Expose artifact tools
- [ ] Expose static analysis tools
- [ ] Expose explain tools
- [ ] Expose harness tools
- [ ] Expose fuzz status tools
- [ ] Expose crash tools
- [ ] Add MCP documentation

### MCP Tools

```text
cancer_project_list
cancer_artifact_ingest
cancer_artifact_profile
cancer_analyze_static
cancer_list_functions
cancer_explain_artifact
cancer_explain_function
cancer_generate_harness
cancer_create_fuzz_campaign
cancer_get_fuzz_status
cancer_list_crashes
cancer_explain_crash
cancer_generate_report
```

### Acceptance Criteria

- [ ] MCP server starts
- [ ] MCP client can call at least 5 tools
- [ ] MCP responses are structured
- [ ] Dangerous actions require approval or are blocked

---

## Milestone 11 — Agent Mode

### Goal

Allow Cancer to plan and execute safe research workflows.

### Tasks

- [ ] Implement agent planner
- [ ] Implement tool registry
- [ ] Implement execution log
- [ ] Implement approval gate
- [ ] Add static analysis plan
- [ ] Add fuzzing plan
- [ ] Add crash triage plan
- [ ] Add UI agent page

### CLI

```bash
cancer agent plan --artifact <artifact-id>
cancer agent run <plan-id>
```

### Example Plan

```text
1. Profile binary
2. Run static analysis
3. Identify risky imports
4. Rank suspicious functions
5. Ask LLM to explain top risky indicators
6. Suggest harness type
7. Wait for researcher approval before fuzzing
```

### Acceptance Criteria

- [ ] Agent can create a plan
- [ ] Agent can execute safe steps
- [ ] Agent asks for approval before fuzzing
- [ ] Agent blocks unsafe requests
- [ ] Execution log is stored

---

## 10. Final MVP Definition

Cancer MVP is complete when the following are working:

### CLI

- [ ] `cancer init`
- [ ] `cancer ingest`
- [ ] `cancer analyze`
- [ ] `cancer explain`
- [ ] `cancer functions`
- [ ] `cancer harness generate`
- [ ] `cancer fuzz create/run/status`
- [ ] `cancer crash list/show/explain`
- [ ] `cancer report generate`

### UI

- [ ] Dashboard
- [ ] Artifact page
- [ ] Analysis page
- [ ] Function explorer
- [ ] LLM explain page
- [ ] Harness generator
- [ ] Fuzz campaign page
- [ ] Crash triage page
- [ ] Report page

### MCP

- [ ] Analyze binary
- [ ] Explain artifact
- [ ] Explain function
- [ ] Generate harness
- [ ] Show crashes

### Agent

- [ ] Plan workflow
- [ ] Execute static tasks
- [ ] Ask approval for fuzzing
- [ ] Generate evidence-first summary

---

## 11. Suggested Build Order

Build in this order:

```text
1. Core workspace
2. CLI
3. Ingest
4. Static analysis
5. LLM explain
6. UI
7. Function explorer
8. Harness generator
9. Fuzz runner
10. Crash triage
11. Report generator
12. MCP server
13. Agent mode
```

Do not build Agent mode too early. The agent becomes useful only after the underlying tools are stable.

---

## 12. Safety and Guardrails

Cancer must remain a defensive research platform.

### Allowed

- Static analysis
- Binary metadata extraction
- Function explanation
- Harness generation
- Fuzzing in isolated lab
- Crash triage
- Patch understanding
- Report generation

### Blocked

- Weaponized exploit generation
- Public target attack automation
- Credential theft
- Persistence
- Stealth
- Evasion
- Malware deployment
- Unauthorized access workflows

### Required Research Language

Use careful language:

```text
Good:
- suspected memory corruption
- impact hypothesis
- root cause candidate
- evidence suggests
- requires further validation

Avoid:
- confirmed RCE, unless fully proven
- guaranteed exploitability
- weaponized payload
```

---

## 13. README Draft

```md
# ♋ Cancer

Lightweight AI-assisted Binary Vulnerability Research Platform.

Cancer helps security researchers perform authorized binary analysis, attack surface discovery, fuzzing harness generation, fuzzing campaign management, crash triage, and evidence-first vulnerability reporting.

## Features

- CLI-first workflow
- Lightweight Web UI
- Binary ingestion and profiling
- Static analysis
- Function risk ranking
- LLM-assisted explanations
- Harness generation
- Fuzzing campaigns
- Crash triage
- MCP server
- Agent mode

## Philosophy

Cancer is evidence-first.

It does not claim exploitability without evidence.
It does not generate weaponized exploits.
It helps researchers move from binary artifacts to clear, reviewable vulnerability intelligence.
```

---

## 14. Initial Developer Tasks

Start with these tasks:

```text
Task 1:
Create Python project with uv, FastAPI, Typer, SQLModel, Pydantic Settings.

Task 2:
Implement `cancer --help`, `cancer version`, and `cancer init`.

Task 3:
Create `.cancer/` workspace with SQLite database.

Task 4:
Implement artifact ingestion and SHA256 calculation.

Task 5:
Implement basic file metadata extraction.

Task 6:
Implement static analysis using file, strings, readelf/objdump where available.

Task 7:
Implement LLM gateway with structured output.

Task 8:
Add minimal Web UI showing project and artifact details.

Task 9:
Add harness templates.

Task 10:
Add MCP server skeleton.
```

---

## 15. Definition of "Smart"

Cancer is smart when it can answer:

```text
What is this binary?
What does it appear to do?
What inputs might it process?
Which APIs look risky?
Which functions should I review first?
What evidence do we have?
What evidence is missing?
What fuzzing strategy makes sense?
Is this crash meaningful?
How should I write the report?
```

Cancer should always explain using:

```text
Hypothesis:
Evidence:
Missing Evidence:
Confidence:
Safe Next Steps:
```
