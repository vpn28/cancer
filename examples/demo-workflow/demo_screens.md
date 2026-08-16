# Cancer Demo — Screen-by-Screen Walkthrough

This document shows what each UI screen looks like after running
`load_demo_workspace.py` or the full demo workflow.

---

## Dashboard — `/ui/`

```
╔══════════════════════════════════════════════════════════════╗
║  Cancer — Research Cockpit                      [DEFENSIVE]  ║
╠══════════════════════════════════════════════════════════════╣
║  Artifacts  Analyses  Functions  Harnesses  Campaigns  ...   ║
╠══════════════════════════════════════════════════════════════╣
║                                                              ║
║  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐    ║
║  │ Artifacts│  │ Analyses │  │Functions │  │Harnesses │    ║
║  │    1     │  │    1     │  │    4     │  │    2     │    ║
║  └──────────┘  └──────────┘  └──────────┘  └──────────┘    ║
║                                                              ║
║  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐    ║
║  │Campaigns │  │ Crashes  │  │ Reports  │  │  Plans   │    ║
║  │    1     │  │    1     │  │    1     │  │    1     │    ║
║  └──────────┘  └──────────┘  └──────────┘  └──────────┘    ║
║                                                              ║
║  Recent Activity                                             ║
║  ─────────────────────────────────────────────────────────  ║
║  • demo_parser ingested                                      ║
║  • static analysis complete                                  ║
║  • 2 harnesses generated                                     ║
║  • mock crash imported (SIGFPE)                              ║
║  • report generated                                          ║
║  • agent plan created                                        ║
║                                                              ║
║  Suggested Next Steps                                        ║
║  ─────────────────────────────────────────────────────────  ║
║  → Review crash triage evidence                              ║
║  → Run AFL++ fuzzing with seeds corpus (if available)        ║
║  → Approve agent plan steps                                  ║
╚══════════════════════════════════════════════════════════════╝
```

---

## Artifacts — `/ui/artifacts`

```
┌──────────────────────────────────────────────────────────────┐
│  Artifacts                                 [Ingest New ▸]    │
├────────────────────────────────────────────────────────────  │
│  ID          Filename         Type         Size     Ingested  │
│  ──────────  ──────────────── ──────────── ──────── ───────── │
│  abc12…      demo_parser      ELF/C-source 5.4 KB   just now  │
└──────────────────────────────────────────────────────────────┘
```

---

## Artifact Detail — `/ui/artifacts/abc12…`

```
┌─────────────────────────────────────────────────────────────┐
│  demo_parser                              [Run Ghidra ▸]     │
├─────────────────────────────────────────────────────────────┤
│  SHA-256 : d3a4c…                                           │
│  Type    : C source / ELF executable                        │
│  Size    : 5.4 KB                                           │
│                                                             │
│  Analysis Status  : complete                                │
│  Interesting Strings: Content-Length, upload, token, …      │
│  Suspicious APIs  : memcpy, fopen, malloc, snprintf, …      │
└─────────────────────────────────────────────────────────────┘
```

---

## Functions — `/ui/functions/abc12…`

```
┌─────────────────────────────────────────────────────────────┐
│  Functions   demo_parser                    [Search …]       │
├──────────────────────────────────────────── ─────────────── │
│  Name                     Risk   Calls                       │
│  ──────────────────────── ────── ──────────────────────────  │
│  touch_suspicious_patterns  85   memcpy, snprintf            │
│  parse_demo                 70   memcmp, printf, strstr      │
│  main                       55   fopen, fclose, parse_demo   │
│  read_all                   40   malloc, realloc, fread      │
└─────────────────────────────────────────────────────────────┘
```

---

## Harnesses — `/ui/harnesses`

```
┌─────────────────────────────────────────────────────────────┐
│  Harnesses                             [Generate ▸]          │
├──────────────────────────────────────────────────────────── │
│  ID     Artifact       Type   Status      Generated          │
│  ──────  ───────────── ──────  ─────────── ───────────────── │
│  h1…    demo_parser   file   generated   just now           │
│  h2…    demo_parser   afl    generated   just now           │
└─────────────────────────────────────────────────────────────┘
```

---

## Crashes — `/ui/crashes`

```
┌─────────────────────────────────────────────────────────────┐
│  Crashes                                [Import ▸]           │
├─────────────────────────────────────────────────────────────│
│  ID     Campaign   Kind             Signal  Severity         │
│  ──────  ─────────  ──────────────── ──────  ──────────────── │
│  c1…    cmp1…      divide_by_zero   SIGFPE  medium           │
│                                                              │
│  ▼ Evidence                                                  │
│    Hypothesis: Payload 0x21 0x21 triggers toy crash path     │
│    Signal    : SIGFPE                                        │
│    Repro     : ./demo_parser seeds/seed_edge_1.bin           │
└─────────────────────────────────────────────────────────────┘
```

---

## Reports — `/ui/reports`

```
┌─────────────────────────────────────────────────────────────┐
│  Reports                              [Generate ▸]           │
├─────────────────────────────────────────────────────────────│
│  ID     Artifact       Title                  Created        │
│  ──────  ───────────── ────────────────────── ─────────────── │
│  r1…    demo_parser   Static Analysis Review  just now       │
│                                                              │
│  [Preview Markdown ▸]                                        │
└─────────────────────────────────────────────────────────────┘
```

---

## Agent — `/ui/agent`

```
┌─────────────────────────────────────────────────────────────┐
│  Agent Plans                        [Create Plan ▸]          │
├─────────────────────────────────────────────────────────────│
│  Plan: Perform evidence-first review of demo_parser          │
│  Status: created                                             │
│                                                              │
│  Steps:                                                      │
│  1. extract_signals        [pending]                         │
│  2. list_functions         [pending]                         │
│  3. generate_harness       [pending] [requires approval]     │
│  4. create_fuzz_campaign   [pending] [requires approval]     │
│  5. generate_report        [pending] [requires approval]     │
│                                                              │
│  [Run Plan ▸]                                                │
└─────────────────────────────────────────────────────────────┘
```

---

## MCP — `/ui/mcp`

```
┌─────────────────────────────────────────────────────────────┐
│  MCP Server                                                  │
├─────────────────────────────────────────────────────────────│
│  Start server:                                               │
│    cancer mcp serve                                          │
│                                                              │
│  Config (claude_desktop_config.json):                        │
│    {                                                         │
│      "mcpServers": {                                         │
│        "cancer": {                                           │
│          "command": "cancer",                                │
│          "args": ["mcp", "serve"]                            │
│        }                                                     │
│      }                                                       │
│    }                                                         │
│                                                              │
│  Safety model: local only — no external network calls        │
└─────────────────────────────────────────────────────────────┘
```
