# Cancer Demo Report — demo_parser

**Artifact:** demo_parser  
**Format:** ELF executable (Linux) or PE executable (Windows)  
**Analysis date:** (demo)  
**Researcher:** local demo  

---

## Summary

`demo_parser` is a toy local C binary created specifically for Cancer demo use.
It parses a minimal custom binary format with a `CANCER` magic header and demonstrates
the full Cancer research workflow from artifact ingestion through harness generation
and optional local fuzzing.

This report is the expected output produced by `cancer report generate --artifact <id>`.

---

## File Information

| Field         | Value                               |
|---------------|-------------------------------------|
| Filename      | demo_parser                         |
| Format        | ELF/PE executable                   |
| Architecture  | x86-64                              |
| Size          | ~15–30 KB (varies by toolchain)     |
| SHA-256       | (computed at ingest time)           |

---

## Interesting Strings

The following strings were identified in the binary and suggest an HTTP/API-like
parsing context:

- `Content-Length`
- `upload`
- `token`
- `debug`
- `/api/demo`

These strings are present as literal constants and are surfaced by Cancer's string
extraction step.

---

## Suspicious API Patterns

| API        | Risk Note                                                       |
|------------|-----------------------------------------------------------------|
| `memcpy`   | Unchecked copy — destination buffer is 32 bytes, length unchecked |
| `snprintf` | Payload pointer may not be null-terminated at buffer boundary  |
| `fopen`    | File-input surface via attacker-controlled `argv[1]`           |
| `fread`    | Reads unbounded bytes from file into heap buffer               |
| `malloc`   | Dynamic allocation; error path exits early                     |
| `realloc`  | Realloc failure frees buffer and returns NULL                  |

---

## Function Risk Summary

| Function                  | Risk Score | Key Indicators             |
|---------------------------|------------|----------------------------|
| `touch_suspicious_patterns` | 85       | memcpy, snprintf           |
| `parse_demo`              | 70         | memcmp, format string      |
| `main`                    | 55         | fopen, argv-controlled path |
| `read_all`                | 40         | malloc, realloc, fread     |

---

## Evidence

- Binary accepts attacker-controlled file path via `argv[1]`.
- `fopen` / `fread` used to read entire file without size constraint.
- `memcpy(buffer, payload, payload_len)` copies payload into a 32-byte stack buffer without checking `payload_len`.
- Toy crash path: payload starting with bytes `0x21 0x21` triggers a controlled divide-by-zero.
- Interesting strings suggest simulated HTTP/API parsing context.

---

## Missing Evidence

- No decompiled function context without Ghidra.
- No dynamic execution trace.
- No import table without ELF/PE parser.

---

## Harnesses Generated

- **File harness** — reads from a file path, suitable for local corpus-based testing.
- **AFL++ harness** — accepts stdin, suitable for `afl-fuzz` with the `seeds/` corpus.

---

## Recommended Next Steps

1. Review `touch_suspicious_patterns` for the unchecked memcpy.
2. Run a local fuzz campaign against the AFL harness with the `seeds/` corpus.
3. Import any crashes found: `cancer crash import --campaign <campaign-id>`.
4. Triage crash evidence and generate an updated report.

---

## Safety Note

This is a local demo only. Do not deploy `demo_parser` outside your research lab.
