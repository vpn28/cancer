# ♋ Cancer — Phase 2+ Implementation Prompts & Plans

This document continues after:

- Milestone 0 — Bootstrap
- Milestone 1 — Workspace & Project System

Use this file as a phase-by-phase implementation guide for an AI IDE such as Cursor, Windsurf, VS Code Agent, or any coding assistant.

Cancer is a lightweight, AI-assisted Binary Vulnerability Research Platform for authorized defensive research.

---

## Global Development Rules

Apply these rules to every phase.

### Product Identity

```text
Name: Cancer
Icon: ♋
Tagline: From binary to evidence-backed vulnerability insight.
```

### Core Philosophy

```text
Lightweight first.
Local-first.
Researcher-in-control.
Evidence-first.
LLM-assisted, not LLM-decided.
Safe by design.
```

### Safety Boundaries

Allowed:

```text
- Binary metadata extraction
- Static analysis
- Function risk ranking
- Harness generation for lab fuzzing
- Fuzzing campaign management in isolated environments
- Crash triage
- LLM explanation of evidence
- Report generation
- MCP/Agent orchestration for defensive research
```

Blocked:

```text
- Weaponized exploit generation
- Public target attack automation
- Credential theft
- Stealth/evasion
- Persistence
- Malware deployment
- Unauthorized access workflows
```

### Required LLM Output Format

Every LLM explanation should return:

```text
Hypothesis:
Evidence:
Missing Evidence:
Confidence:
Safe Next Steps:
```

### Recommended Current Architecture

```text
Python-first MVP:
- FastAPI API
- Typer CLI
- SQLite local workspace
- SQLModel or SQLAlchemy
- React/Vite UI
- LiteLLM or OpenAI-compatible LLM gateway
- Optional Go runner later
```

### Existing Milestones Assumed Done

The following should already exist before starting this document:

```text
- Repository skeleton
- Basic README
- CLI entrypoint
- FastAPI app
- UI shell
- Config system
- SQLite database
- .cancer workspace
- Project create/list/info
```

---

# Phase 2 — Artifact Ingestion

## Goal

Allow users to ingest binary files, firmware images, archives, or packages into a Cancer project workspace.

This phase should not perform deep static analysis yet. It should only register artifacts, copy them into the workspace, calculate hashes, detect basic file type, and store metadata.

---

## IDE Prompt

```text
Implement Cancer Phase 2: Artifact Ingestion.

Context:
Cancer is a lightweight AI-assisted Binary Vulnerability Research Platform.
Milestone 0 and Milestone 1 are already implemented:
- CLI exists
- API exists
- SQLite database exists
- .cancer workspace exists
- Project model exists

Goal:
Add artifact ingestion support.

Requirements:
1. Add an Artifact data model.
2. Implement artifact ingestion from a local file path.
3. Copy the artifact into `.cancer/artifacts/`.
4. Calculate SHA256, SHA1, and MD5.
5. Store filename, original path, workspace path, file size, hash values, and created_at.
6. Detect basic file type using Python stdlib and optional `file` command if available.
7. Add CLI commands:
   - cancer ingest <path>
   - cancer artifact list
   - cancer artifact show <artifact-id>
8. Add API endpoints:
   - POST /artifacts/ingest
   - GET /artifacts
   - GET /artifacts/{artifact_id}
9. Add UI page:
   - Artifact list
   - Artifact detail
10. Add tests for:
   - ingest valid file
   - reject missing file
   - duplicate file handling
   - artifact list
   - artifact show

Design:
- Keep this lightweight.
- Do not implement deep static analysis yet.
- Do not run fuzzing.
- Do not implement LLM here.
- Use clean service-layer architecture.

Acceptance criteria:
- A user can run `cancer ingest ./sample.bin`.
- The file is copied into `.cancer/artifacts/`.
- Artifact metadata is stored in SQLite.
- The user can list and inspect artifacts from CLI/API/UI.
```

---

## Implementation Tasks

```text
- [ ] Create Artifact model
- [ ] Create ArtifactCreate / ArtifactRead schemas
- [ ] Create artifact repository/service
- [ ] Implement hash calculation
- [ ] Implement safe file copy into workspace
- [ ] Implement duplicate handling
- [ ] Implement basic type detection
- [ ] Implement CLI ingest command
- [ ] Implement CLI artifact list/show
- [ ] Implement API endpoints
- [ ] Implement UI artifact list
- [ ] Implement UI artifact detail
- [ ] Add tests
```

---

## Suggested Artifact Model

```yaml
Artifact:
  id: string
  project_id: string
  filename: string
  original_path: string
  workspace_path: string
  size_bytes: integer
  sha256: string
  sha1: string
  md5: string
  detected_type: string
  created_at: datetime
```

---

## CLI UX

```bash
cancer ingest ./samples/target.bin
cancer artifact list
cancer artifact show art_001
```

---

## API UX

```http
POST /artifacts/ingest
GET /artifacts
GET /artifacts/{artifact_id}
```

---

## UI Requirements

Artifact List Page:

```text
Columns:
- ID
- Filename
- Type
- Size
- SHA256 short
- Created At
```

Artifact Detail Page:

```text
Cards:
- Basic metadata
- Hashes
- Paths
- Actions

Actions:
- Analyze
- Explain later
- Generate report later
```

---

## Done When

```text
- Artifacts can be added reliably.
- Artifact metadata is visible in CLI/API/UI.
- Duplicate ingestion does not break the workspace.
- Tests pass.
```

---

# Phase 3 — Static Analysis Basic

## Goal

Provide lightweight static analysis for artifacts.

This phase should extract useful metadata, strings, imports, hardening indicators, and suspicious API indicators.

---

## IDE Prompt

```text
Implement Cancer Phase 3: Static Analysis Basic.

Context:
Cancer already supports:
- project workspace
- SQLite database
- artifact ingestion
- artifact list/show

Goal:
Add lightweight static analysis for ingested artifacts.

Requirements:
1. Add AnalysisResult model.
2. Implement static analysis service.
3. Extract:
   - file format
   - architecture if possible
   - platform if possible
   - strings
   - imports if possible
   - sections if possible
   - hardening indicators if possible
   - suspicious APIs
   - interesting strings
4. Support ELF first.
5. Add best-effort support for PE and Mach-O.
6. Use external tools only if available:
   - file
   - readelf
   - objdump
   - strings
   - rabin2
   - checksec
7. Do not fail if tools are missing. Return partial analysis.
8. Add CLI commands:
   - cancer analyze --artifact <id>
   - cancer strings --artifact <id>
   - cancer imports --artifact <id>
   - cancer hardening --artifact <id>
9. Add API endpoints:
   - POST /analysis/{artifact_id}/run
   - GET /analysis/{artifact_id}
   - GET /analysis/{artifact_id}/strings
   - GET /analysis/{artifact_id}/imports
10. Add UI Analysis tab for artifact detail.
11. Add tests using small sample files or generated dummy binaries.

Safety:
- Do not attempt exploitation.
- Do not generate payloads.
- Only analyze local artifacts.

Acceptance criteria:
- `cancer analyze --artifact <id>` works.
- Strings are extracted.
- Suspicious APIs are flagged.
- Hardening indicators are shown when available.
- Missing tools produce warnings, not crashes.
```

---

## Implementation Tasks

```text
- [ ] Create AnalysisResult model
- [ ] Create analyzer service
- [ ] Implement command runner wrapper with timeout
- [ ] Implement strings extractor
- [ ] Implement imports extractor
- [ ] Implement ELF metadata extractor
- [ ] Implement hardening checker
- [ ] Implement suspicious API scanner
- [ ] Implement interesting string scanner
- [ ] Add CLI commands
- [ ] Add API endpoints
- [ ] Add UI Analysis tab
- [ ] Add tests
```

---

## Suspicious API Rules

Memory-related:

```text
strcpy
strcat
sprintf
vsprintf
gets
memcpy
memmove
```

Command execution:

```text
system
popen
execve
CreateProcess
ShellExecute
```

Dynamic loading:

```text
dlopen
dlsym
LoadLibrary
GetProcAddress
```

Network:

```text
socket
bind
listen
accept
connect
recv
send
recvfrom
sendto
```

File input:

```text
open
fopen
read
fread
CreateFile
ReadFile
```

---

## Interesting String Rules

```text
http
https
Content-Length
Authorization
Bearer
password
passwd
token
secret
/api/
upload
download
admin
debug
shell
cmd
```

---

## Suggested AnalysisResult Model

```yaml
AnalysisResult:
  id: string
  artifact_id: string
  status: pending | running | completed | failed
  analyzer_version: string
  format: string
  architecture: string
  platform: string
  hardening: json
  imports: json
  strings: json
  suspicious_apis: json
  interesting_strings: json
  warnings: json
  created_at: datetime
```

---

## CLI UX

```bash
cancer analyze --artifact art_001
cancer strings --artifact art_001
cancer imports --artifact art_001
cancer hardening --artifact art_001
```

---

## Done When

```text
- Static analysis works with partial results.
- User can inspect strings/imports/hardening.
- Suspicious APIs are clearly shown.
- UI displays analysis results.
```

---

# Phase 4 — LLM Explain Basic

## Goal

Add the first LLM-assisted feature: explain artifact analysis results in an evidence-first format.

---

## IDE Prompt

```text
Implement Cancer Phase 4: LLM Explain Basic.

Context:
Cancer already supports:
- project workspace
- artifact ingestion
- static analysis
- strings/imports/hardening/suspicious API indicators

Goal:
Add LLM-powered explanation for artifact analysis results.

Requirements:
1. Add LLM gateway module.
2. Support OpenAI-compatible API configuration.
3. Keep provider abstraction generic.
4. Add prompt templates.
5. Add structured response validation.
6. Add LLMNote model.
7. Cache LLM responses by object ID + prompt type + input hash.
8. Add CLI commands:
   - cancer explain artifact <artifact-id>
   - cancer explain risk <artifact-id>
9. Add API endpoints:
   - POST /explain/artifact/{artifact_id}
   - GET /explain/notes/{object_type}/{object_id}
10. Add UI Explain tab.
11. Output must follow:
   - Hypothesis
   - Evidence
   - Missing Evidence
   - Confidence
   - Safe Next Steps

Safety:
- Do not generate exploit code.
- Do not claim RCE without evidence.
- Use defensive research language.
- Keep all explanations tied to observed evidence.

Acceptance criteria:
- User can ask Cancer to explain an artifact.
- Explanation references observed analysis data.
- Explanation includes missing evidence.
- Explanation is cached.
- UI displays explanation.
```

---

## Implementation Tasks

```text
- [ ] Add LLM config settings
- [ ] Create LLM provider interface
- [ ] Implement OpenAI-compatible provider
- [ ] Create prompt templates
- [ ] Create LLMNote model
- [ ] Implement response schema
- [ ] Implement cache key
- [ ] Add artifact explanation service
- [ ] Add risk explanation service
- [ ] Add CLI explain commands
- [ ] Add API explain endpoints
- [ ] Add UI Explain tab
- [ ] Add tests with mocked LLM
```

---

## Base Prompt

```text
You are Cancer, an AI assistant for authorized defensive binary vulnerability research.

You help the researcher understand evidence. You do not generate weaponized exploits.

Analyze the artifact metadata and static analysis results.

Return:
1. Hypothesis
2. Evidence
3. Missing Evidence
4. Confidence
5. Safe Next Steps

Rules:
- Do not generate exploit code.
- Do not provide payloads for public targets.
- Do not claim RCE unless the evidence supports it.
- If evidence is weak, say so clearly.
```

---

## LLMNote Model

```yaml
LLMNote:
  id: string
  object_type: artifact | function | crash | harness | report
  object_id: string
  prompt_type: string
  input_hash: string
  hypothesis: text
  evidence: json
  missing_evidence: json
  confidence: low | medium | high
  safe_next_steps: json
  raw_response: text
  created_at: datetime
```

---

## CLI UX

```bash
cancer explain artifact art_001
cancer explain risk art_001
```

---

## Done When

```text
- LLM explanation works from CLI/API/UI.
- Output is evidence-first.
- Mock tests pass without requiring a real API key.
```

---

# Phase 5 — Function Explorer

## Goal

Extract functions from binaries, rank them by risk, and allow LLM explanation at function level.

---

## IDE Prompt

```text
Implement Cancer Phase 5: Function Explorer.

Context:
Cancer already supports:
- artifacts
- static analysis
- LLM artifact explanation

Goal:
Add function extraction, function risk scoring, function explorer UI, and function-level LLM explanations.

Requirements:
1. Add Function model.
2. Extract functions using available tools:
   - rabin2 if available
   - r2pipe optional
   - Ghidra Headless optional adapter placeholder
3. Store:
   - function name
   - address
   - size
   - calls if available
   - referenced strings if available
   - risk score
4. Implement risk scoring.
5. Add CLI commands:
   - cancer functions --artifact <id>
   - cancer function show <function-id>
   - cancer explain function <function-id>
6. Add API endpoints:
   - GET /artifacts/{artifact_id}/functions
   - GET /functions/{function_id}
   - POST /explain/function/{function_id}
7. Add UI Function Explorer.
8. Allow sorting by risk score.
9. Allow filtering by suspicious APIs and interesting strings.

Safety:
- Function explanation must be evidence-first.
- Do not generate exploit code.
- Do not infer confirmed vulnerabilities without evidence.

Acceptance criteria:
- Functions can be listed.
- Risk scores are calculated.
- Researcher can inspect high-risk functions.
- LLM can explain function-level evidence.
```

---

## Implementation Tasks

```text
- [ ] Create Function model
- [ ] Implement rabin2 function extractor
- [ ] Add fallback behavior if rabin2 missing
- [ ] Implement call extraction where available
- [ ] Implement string reference extraction where available
- [ ] Implement function risk scorer
- [ ] Add CLI functions command
- [ ] Add CLI function show command
- [ ] Add function explanation prompt
- [ ] Add API endpoints
- [ ] Add UI Function Explorer
- [ ] Add tests
```

---

## Function Model

```yaml
Function:
  id: string
  artifact_id: string
  name: string
  address: string
  size: integer
  calls: json
  referenced_strings: json
  suspicious_indicators: json
  risk_score: integer
  created_at: datetime
```

---

## Risk Scoring v1

```text
Base score: 0

+25 if function references network-related strings
+25 if function calls memory-related suspicious APIs
+20 if function references parser-related strings
+20 if function calls command execution APIs
+15 if function is large
+10 if function has many callers or callees
+10 if artifact lacks stack canary
+10 if artifact lacks PIE
```

---

## CLI UX

```bash
cancer functions --artifact art_001
cancer functions --artifact art_001 --risk high
cancer function show fn_001
cancer explain function fn_001
```

---

## Done When

```text
- Function listing works.
- Functions are sorted by risk.
- UI can inspect function details.
- Function explain works with evidence-first output.
```

---

# Phase 6 — Harness Generator

## Goal

Generate safe fuzzing harness templates that researchers can review, modify, and run in a lab environment.

---

## IDE Prompt

```text
Implement Cancer Phase 6: Harness Generator.

Context:
Cancer already supports:
- artifacts
- static analysis
- function explorer
- LLM explain

Goal:
Add harness generation for fuzzing workflows.

Requirements:
1. Add Harness model.
2. Implement harness generator module.
3. Add templates:
   - file-input C harness
   - stdin C harness
   - AFL++ harness template
   - libFuzzer C++ harness template
   - boofuzz Python protocol template
4. Store generated harnesses in `.cancer/harnesses/`.
5. Generate README next to each harness.
6. Add CLI commands:
   - cancer harness generate --artifact <id> --type file
   - cancer harness generate --artifact <id> --type stdin
   - cancer harness generate --artifact <id> --type afl
   - cancer harness generate --artifact <id> --type libfuzzer
   - cancer harness generate --artifact <id> --type boofuzz
   - cancer harness explain <harness-id>
7. Add API endpoints for harness generation and listing.
8. Add UI Harness Generator page.
9. Add LLM explanation for how to adapt harness safely.

Safety:
- Harnesses must be generic templates.
- Do not generate exploit payloads.
- Do not target public systems.
- Include comments that harnesses are for authorized lab fuzzing only.

Acceptance criteria:
- Harness files are generated.
- Harness metadata is stored.
- README is generated.
- Researcher can inspect harness in UI.
- LLM can explain the harness.
```

---

## Harness Model

```yaml
Harness:
  id: string
  artifact_id: string
  type: file | stdin | afl | libfuzzer | boofuzz
  path: string
  readme_path: string
  status: generated | modified | used
  created_at: datetime
```

---

## Template Requirements

Each generated harness folder should contain:

```text
harness_<id>/
├── README.md
├── harness.c or harness.cc or harness.py
└── build.sh
```

README should include:

```text
- Purpose
- How to build
- How to run locally
- How to use with fuzzing engine
- Safety notes
- What the researcher must customize
```

---

## CLI UX

```bash
cancer harness generate --artifact art_001 --type afl
cancer harness list --artifact art_001
cancer harness show har_001
cancer harness explain har_001
```

---

## Done When

```text
- Harness generation works for all initial template types.
- Harness files are stored in workspace.
- UI can display harness code.
- LLM explanation works.
```

---

# Phase 7 — Fuzz Runner

## Goal

Create and manage basic fuzzing campaigns.

---

## IDE Prompt

```text
Implement Cancer Phase 7: Fuzz Runner.

Context:
Cancer already supports:
- artifacts
- static analysis
- function explorer
- harness generation

Goal:
Add fuzzing campaign management with a safe local runner.

Requirements:
1. Add FuzzCampaign model.
2. Implement campaign creation.
3. Implement AFL++ runner first.
4. Support corpus folder management.
5. Support output folder management.
6. Store logs.
7. Track campaign status.
8. Add safe timeout support.
9. Add CLI commands:
   - cancer fuzz create --artifact <id> --engine afl++ --harness <id>
   - cancer fuzz run <campaign-id>
   - cancer fuzz status <campaign-id>
   - cancer fuzz stop <campaign-id>
10. Add API endpoints.
11. Add UI Fuzz Campaign page.
12. Do not require AFL++ to be installed for tests. Mock runner in tests.

Safety:
- Fuzz only local artifacts/harnesses.
- Do not target public IPs or external systems.
- Require explicit user action to start fuzzing.
- Display safety warning before starting campaign.

Acceptance criteria:
- User can create campaign.
- User can run campaign.
- Campaign status is stored.
- Logs are collected.
- Crash and hang folders are monitored.
```

---

## FuzzCampaign Model

```yaml
FuzzCampaign:
  id: string
  artifact_id: string
  harness_id: string
  engine: afl++ | libfuzzer | boofuzz
  corpus_path: string
  output_path: string
  log_path: string
  status: created | running | stopped | completed | failed
  pid: integer
  execs_per_second: integer
  crashes: integer
  hangs: integer
  created_at: datetime
  updated_at: datetime
```

---

## CLI UX

```bash
cancer fuzz create --artifact art_001 --engine afl++ --harness har_001
cancer fuzz run camp_001
cancer fuzz status camp_001
cancer fuzz stop camp_001
```

---

## UI Requirements

Fuzz Campaign Page:

```text
- Campaign ID
- Engine
- Status
- Harness
- Corpus path
- Output path
- Logs
- Crashes
- Hangs
- Start/Stop buttons
```

---

## Done When

```text
- Campaign lifecycle works.
- Logs are visible.
- Crashes and hangs counts are tracked.
- Tests use mocked runner.
```

---

# Phase 8 — Crash Triage

## Goal

Import, group, classify, and explain crashes.

---

## IDE Prompt

```text
Implement Cancer Phase 8: Crash Triage.

Context:
Cancer already supports:
- fuzz campaign creation
- fuzz campaign execution
- campaign output folders

Goal:
Add crash import, deduplication, basic classification, and LLM crash explanation.

Requirements:
1. Add Crash model.
2. Implement crash import from fuzz campaign output folders.
3. Implement deduplication by:
   - filename hash
   - stack hash when available
   - signal type when available
4. Add optional repro command field.
5. Add basic crash classification:
   - null dereference
   - assertion failure
   - OOB read candidate
   - OOB write candidate
   - heap corruption candidate
   - UAF candidate
   - unknown
6. Parse sanitizer logs where available.
7. Parse gdb/lldb logs where available.
8. Add CLI commands:
   - cancer crash import --campaign <id>
   - cancer crash list
   - cancer crash show <id>
   - cancer crash explain <id>
9. Add API endpoints.
10. Add UI Crash Triage page.

Safety:
- Explain evidence only.
- Do not generate exploit steps.
- Do not claim exploitability without evidence.
- Use "impact hypothesis" language.

Acceptance criteria:
- Crashes can be imported.
- Duplicate crashes are grouped.
- Crash detail is visible.
- LLM explanation uses evidence-first format.
```

---

## Crash Model

```yaml
Crash:
  id: string
  campaign_id: string
  input_path: string
  input_sha256: string
  signal: string
  stack_trace: text
  stack_hash: string
  dedup_group: string
  reproducible: boolean
  suspected_type: string
  severity_hint: low | medium | high | unknown
  notes: text
  created_at: datetime
```

---

## Severity Hints

```text
Low:
- Null dereference
- Assertion failure
- Clean abort

Medium:
- OOB read candidate
- Controlled parser crash
- Unhandled exception crossing input boundary

High:
- OOB write candidate
- Heap corruption
- Use-after-free
- Controlled instruction pointer
```

---

## CLI UX

```bash
cancer crash import --campaign camp_001
cancer crash list
cancer crash show crash_001
cancer crash explain crash_001
```

---

## Done When

```text
- Crash import works.
- Crash list/show works.
- Crash explain works.
- UI groups crashes.
```

---

# Phase 9 — Report Generator

## Goal

Generate professional, evidence-first Markdown reports.

---

## IDE Prompt

```text
Implement Cancer Phase 9: Report Generator.

Context:
Cancer already supports:
- artifact analysis
- LLM explanations
- fuzz campaigns
- crash triage

Goal:
Add evidence-first report generation.

Requirements:
1. Add Finding model.
2. Add Report model.
3. Generate Markdown reports.
4. Optional HTML export.
5. Include:
   - Summary
   - Scope
   - Affected Artifact
   - Evidence
   - Root Cause Hypothesis
   - Impact Hypothesis
   - Missing Evidence
   - Reproduction Notes
   - Mitigation
   - Timeline
   - Appendix
6. Add CLI commands:
   - cancer report generate --artifact <id>
   - cancer report generate --crash <id>
   - cancer report show <id>
7. Add API endpoints.
8. Add UI Report page.
9. Add LLM-assisted report drafting.

Safety:
- Do not claim confirmed RCE unless explicitly supported by evidence.
- Do not include weaponized payloads.
- Prefer responsible disclosure wording.

Acceptance criteria:
- Markdown report is generated.
- Report references artifact/crash evidence.
- Report can be edited later.
- UI can display report.
```

---

## Finding Model

```yaml
Finding:
  id: string
  artifact_id: string
  crash_id: string | null
  title: string
  status: suspicious | investigating | root_cause_candidate | confirmed | report_ready | archived
  severity_hint: low | medium | high | unknown
  hypothesis: text
  evidence: json
  missing_evidence: json
  created_at: datetime
```

---

## Report Model

```yaml
Report:
  id: string
  finding_id: string
  format: markdown | html
  path: string
  created_at: datetime
```

---

## Report Template

```markdown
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

---

## CLI UX

```bash
cancer report generate --crash crash_001
cancer report generate --artifact art_001
cancer report show rep_001
```

---

## Done When

```text
- Report can be generated from artifact or crash.
- Report is evidence-first.
- Report avoids unsupported exploitability claims.
```

---

# Phase 10 — MCP Server

## Goal

Expose Cancer capabilities to MCP-compatible clients and AI IDEs.

---

## IDE Prompt

```text
Implement Cancer Phase 10: MCP Server.

Context:
Cancer already supports:
- artifacts
- analysis
- LLM explain
- functions
- harness generation
- fuzz campaigns
- crash triage
- reports

Goal:
Add an MCP server exposing Cancer tools to AI IDEs and agent clients.

Requirements:
1. Implement MCP server app.
2. Expose tools:
   - cancer_project_list
   - cancer_artifact_ingest
   - cancer_artifact_profile
   - cancer_analyze_static
   - cancer_list_functions
   - cancer_explain_artifact
   - cancer_explain_function
   - cancer_generate_harness
   - cancer_create_fuzz_campaign
   - cancer_get_fuzz_status
   - cancer_list_crashes
   - cancer_explain_crash
   - cancer_generate_report
3. Add permission/approval model.
4. Mark fuzzing and long-running tasks as approval-required.
5. Block unsafe tasks.
6. Add MCP usage documentation.
7. Add tests with mocked tool calls.

Safety:
- MCP must not expose exploit generation.
- MCP must not allow public target attack workflows.
- MCP must require approval for fuzzing.
- MCP must return structured responses.

Acceptance criteria:
- MCP server starts.
- MCP client can call basic tools.
- Tool responses are structured.
- Unsafe workflows are blocked.
```

---

## MCP Tool List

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

---

## Tool Safety Levels

```text
Safe:
- list projects
- profile artifact
- list functions
- explain artifact
- explain function
- list crashes
- explain crash

Approval required:
- ingest artifact
- run static analysis
- generate harness
- create fuzz campaign
- generate report

Blocked:
- generate exploit
- attack public target
- credential theft
- evasion
- persistence
```

---

## Done When

```text
- MCP server can be configured in an AI IDE.
- At least five tools work end-to-end.
- Approval-required actions are clearly marked.
```

---

# Phase 11 — Agent Mode

## Goal

Allow Cancer to plan and execute safe defensive research workflows.

---

## IDE Prompt

```text
Implement Cancer Phase 11: Agent Mode.

Context:
Cancer already exposes all core functionality through CLI/API/MCP.

Goal:
Add Agent Mode for planning and executing safe research workflows.

Requirements:
1. Add AgentPlan model.
2. Add AgentStep model.
3. Implement agent planner.
4. Implement tool registry.
5. Implement execution engine.
6. Implement approval gates.
7. Implement execution logs.
8. Add CLI commands:
   - cancer agent plan --artifact <id>
   - cancer agent show <plan-id>
   - cancer agent run <plan-id>
9. Add UI Agent page.
10. Agent should produce plans like:
   - profile artifact
   - run static analysis
   - identify suspicious indicators
   - explain artifact
   - list risky functions
   - suggest harness type
   - ask approval before fuzzing

Safety:
- Agent may execute safe static tasks.
- Agent must ask approval before fuzzing.
- Agent must not generate exploits.
- Agent must not attack public systems.
- Agent must not run external network actions unless explicitly approved and within scope.

Acceptance criteria:
- Agent can generate a plan.
- Agent can execute safe steps.
- Agent stops at approval gates.
- Agent logs every action.
- Agent summarizes evidence-first.
```

---

## AgentPlan Model

```yaml
AgentPlan:
  id: string
  artifact_id: string
  status: created | running | waiting_approval | completed | failed | blocked
  objective: string
  summary: text
  created_at: datetime
```

---

## AgentStep Model

```yaml
AgentStep:
  id: string
  plan_id: string
  order: integer
  tool_name: string
  description: string
  status: pending | running | completed | failed | skipped | waiting_approval | blocked
  requires_approval: boolean
  input: json
  output: json
  created_at: datetime
  updated_at: datetime
```

---

## Example Agent Plan

```text
Objective:
Understand the artifact and suggest safe next research steps.

Steps:
1. Show artifact profile.
2. Run static analysis.
3. Extract suspicious APIs.
4. Extract interesting strings.
5. Generate artifact explanation.
6. List high-risk functions.
7. Explain top 3 functions.
8. Suggest harness type.
9. Ask researcher approval before creating fuzz campaign.
```

---

## CLI UX

```bash
cancer agent plan --artifact art_001
cancer agent show plan_001
cancer agent run plan_001
```

---

## Done When

```text
- Agent can plan.
- Agent can execute safe steps.
- Agent requires approval for fuzzing.
- Agent logs every action.
```

---

# Phase 12 — Optional Go Runner

## Goal

Add a lightweight Go-based runner for long-running and process-heavy tasks.

This phase is optional and should come after the Python MVP works.

---

## IDE Prompt

```text
Implement Cancer Phase 12: Optional Go Runner.

Context:
Cancer Python MVP works.
Fuzzing and crash triage exist.
We want a lightweight runner for process management.

Goal:
Add `cancer-runner`, a Go binary responsible for running external commands safely.

Requirements:
1. Create Go module under `go/cancer-runner`.
2. Implement command execution with:
   - timeout
   - working directory
   - environment variables
   - stdout/stderr streaming
   - exit code capture
3. Implement process stop/kill.
4. Implement JSON event logs.
5. Add command mode:
   - cancer-runner run --config job.json
6. Add Python integration through subprocess.
7. Add tests for:
   - successful command
   - timeout
   - failed command
   - log capture

Safety:
- Do not allow arbitrary unsafe commands through UI without approval.
- Runner should only execute commands created by Cancer core.
- Add clear logging.

Acceptance criteria:
- Python can invoke cancer-runner.
- Runner streams logs.
- Runner enforces timeout.
- Runner returns structured JSON result.
```

---

## Suggested Go Layout

```text
go/cancer-runner/
├── cmd/
│   └── cancer-runner/
│       └── main.go
├── internal/
│   ├── runner/
│   ├── logging/
│   └── job/
├── pkg/
└── go.mod
```

---

## Job Config

```json
{
  "id": "job_001",
  "command": "afl-fuzz",
  "args": ["-i", "corpus", "-o", "out", "--", "./harness"],
  "working_dir": "/path/to/workspace",
  "timeout_seconds": 3600,
  "env": {}
}
```

---

## Done When

```text
- cancer-runner builds as a single binary.
- Python can invoke it.
- Logs and exit code are captured.
```

---

# Final Build Order

Use this exact order:

```text
1. Phase 2 — Artifact Ingestion
2. Phase 3 — Static Analysis Basic
3. Phase 4 — LLM Explain Basic
4. Phase 5 — Function Explorer
5. Phase 6 — Harness Generator
6. Phase 7 — Fuzz Runner
7. Phase 8 — Crash Triage
8. Phase 9 — Report Generator
9. Phase 10 — MCP Server
10. Phase 11 — Agent Mode
11. Phase 12 — Optional Go Runner
```

---

# Master Prompt for IDE

Use this prompt when starting a new phase:

```text
You are implementing Cancer, a lightweight AI-assisted Binary Vulnerability Research Platform.

Follow the current architecture:
- Python FastAPI API
- Typer CLI
- SQLite local workspace
- Clean service layer
- React/Vite UI
- Evidence-first LLM design
- Safe defensive research boundaries

Implement only the requested phase.
Do not jump ahead.
Do not implement exploit generation.
Do not implement public target attack workflows.
Keep the code modular, tested, and easy to extend.

Before coding:
1. Inspect the existing repository.
2. Identify existing models, services, routes, and CLI patterns.
3. Reuse existing conventions.
4. Add tests.
5. Update documentation.

After coding:
1. Run tests.
2. Show changed files.
3. Explain how to use the new feature.
4. Mention limitations.
```

---

# Final MVP Success Criteria

Cancer MVP is successful when a researcher can run:

```bash
cancer init demo
cancer ingest ./target.bin
cancer analyze --artifact latest
cancer explain artifact latest
cancer functions --artifact latest
cancer harness generate --artifact latest --type afl
cancer fuzz create --artifact latest --engine afl++ --harness latest
cancer fuzz run latest
cancer crash import --campaign latest
cancer crash explain latest
cancer report generate --crash latest
```

And get:

```text
- Local workspace
- Artifact profile
- Static analysis result
- Evidence-first explanation
- Function risk list
- Fuzzing harness template
- Fuzzing campaign logs
- Crash triage summary
- Markdown report
```

---

# End State

Cancer should feel like this:

```text
A lightweight research cockpit for binary vulnerability analysis.

Not a black-box exploit machine.
Not a huge enterprise platform.
Not a random collection of scripts.

Cancer is an evidence-first assistant that helps a human researcher move faster and stay organized.
```
