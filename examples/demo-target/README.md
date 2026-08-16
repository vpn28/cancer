# Cancer Demo Target

This is an intentionally unsafe toy parser for local Cancer demo runs only.

It is designed to help Cancer demonstrate ingestion, static analysis, harness generation,
agent planning, report generation, and optional local fuzzing in a controlled workspace.

Safety notes:

- Do not ship or deploy this program.
- Do not use it against third-party targets.
- It accepts a tiny custom file format with a `CANCER` magic header and a small payload.
- It contains suspicious strings and patterns on purpose so Cancer has evidence to surface.

Build:

```bash
make
```

Run with a file:

```bash
./demo_parser seeds/seed_valid_1.bin
```

Run with stdin:

```bash
cat seeds/seed_valid_1.bin | ./demo_parser -
```

Expected indicator examples are documented in [expected/expected_indicators.md](expected/expected_indicators.md).