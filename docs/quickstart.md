# Quickstart

1. Install Cancer in editable mode:

```bash
python -m pip install -e .
```

2. Create a workspace:

```bash
cancer init my-research
```

3. Ingest a local sample and inspect it:

```bash
cancer ingest ./samples/sample.bin
cancer artifact list
cancer analyze --artifact <artifact-id>
cancer functions --artifact <artifact-id>
```

If you have a local Ghidra headless install, you can enable the optional enrichment layer before or after analysis:

```bash
cancer ghidra check
cancer ghidra analyze --artifact <artifact-id>
cancer ghidra functions --artifact <artifact-id>
```

4. Open the interactive research cockpit:

```bash
cancer chat
```

The same mode is also available through `cancer interactive` and `cancer tui`.

Inside the session, try:

```text
/help
/status
/analyze latest
/explain latest
/functions latest
/harness latest
/agent plan latest
/ghidra check
/ghidra analyze latest
/ghidra functions latest
```

5. Start the API and browse the UI if you want the web view:

```bash
cancer api serve
# open http://127.0.0.1:8000/
```

For frontend development, run the dedicated Vite app:

```bash
make ui-install
make ui-dev
# open http://127.0.0.1:5173/ui/
```

6. Use the MCP server when needed:

```bash
cancer mcp serve
```

The API serves the built SPA UI under `/ui/`.
