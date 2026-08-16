# Ghidra Enrichment

Cancer can optionally use Ghidra headless exports to enrich function data. The base workflow still works without Ghidra, but when the optional integration is enabled you get better function names, callers, callees, xrefs, and decompiled previews.

---

## 1. Why optional?

Ghidra is a large external tool maintained by the NSA. Cancer keeps it optional so the core workflow (ingest, analyse, explain, fuzz, report) works without any external dependency beyond Python and the OS tool chain. When Ghidra _is_ available, the integration layers its exports on top of the basic function extractor — you do not need to re-run earlier steps.

---

## 2. Install Ghidra

1. Download the latest release from [https://ghidra-sre.org/](https://ghidra-sre.org/) or the [GitHub releases page](https://github.com/NationalSecurityAgency/ghidra/releases).
2. Unzip to a stable location, e.g. `C:\ghidra_11.2` (Windows) or `/opt/ghidra` (Linux/macOS).
3. Java 17+ must be on `PATH` (Ghidra requires it). Check with `java -version`.
4. Confirm the headless launcher exists:
   - Windows: `<ghidra_home>\support\analyzeHeadless.bat`
   - Linux/macOS: `<ghidra_home>/support/analyzeHeadless`

---

## 3. Configure Cancer

Set these environment variables in your local `.env` file or shell before starting the API server:

| Variable | Required | Example |
|---|---|---|
| `CANCER_GHIDRA_ENABLED` | Yes | `true` |
| `CANCER_GHIDRA_HOME` | One of these | `/opt/ghidra` |
| `CANCER_GHIDRA_HEADLESS_PATH` | One of these | `/opt/ghidra/support/analyzeHeadless` |
| `CANCER_GHIDRA_TIMEOUT_SECONDS` | No (default 900) | `600` |

If you provide `CANCER_GHIDRA_HOME`, Cancer locates the headless launcher automatically under `support/`. If you provide `CANCER_GHIDRA_HEADLESS_PATH`, Cancer uses that path directly and ignores `CANCER_GHIDRA_HOME`.

Verify the configuration is picked up:

```bash
cancer ghidra check
```

You should see `enabled: true`, `configured: true`, `available: true`.

---

## 4. CLI usage

```bash
# Check Ghidra availability
cancer ghidra check

# Run headless analysis on an artifact
cancer ghidra analyze --artifact <artifact-id>
cancer ghidra analyze --artifact latest

# List enriched functions
cancer ghidra functions --artifact <artifact-id>

# Read decompiled text for a specific function
cancer ghidra show-function <function-id>
```

`cancer ghidra analyze` is an approval-gated command because it:
- Launches an external process that may take several minutes
- Writes files into the workspace under `.cancer/analysis/ghidra/`

---

## 5. Interactive chat (`cancer chat`)

The same Ghidra workflow is available inside the interactive chat shell:

```
/ghidra check
/ghidra analyze latest
/ghidra analyze <artifact-id>
/ghidra functions latest
```

Natural-language triggers also work:

```
run ghidra on latest
ghidra analyze the latest artifact
show me ghidra functions for latest
```

`/ghidra analyze` always asks for confirmation before running.

---

## 6. UI usage

Open the **Artifact Detail** page for any artifact. If Ghidra is configured, a dedicated **Ghidra** card shows enabled/configured/available status plus a **Run Ghidra analysis** button.

After analysis completes, visit the **Functions** page. The page has three tabs:

### Functions tab (default)
Each function row shows:
- A coloured **source badge**: `basic` (slate), `rabin2` (blue), `ghidra` (purple)
- A **Ghidra status** badge

Clicking any function opens the detail pane on the right, which shows:
- Name, address, source, Ghidra status
- Callers list (cyan)
- Callees list (green)
- Cross-reference counts
- **Neighborhood mini-graph** — an SVG showing callers/callees around the selected function
- Scrollable decompiled C preview (if available)
- An **Explain (with decompiled context)** button

### Call Graph tab
A full SVG call graph of all functions in the artifact. Features:
- Force-directed layout (no external dependencies, pure TypeScript)
- Pan (drag background) and zoom (scroll wheel)
- Fit-view / 1:1 buttons
- Toolbar: name filter, risk filter (High/Medium/Low), source filter, decompiled-only checkbox
- Node colour = risk level (red = high, amber = medium, slate = low)
- Node border = source (purple = ghidra, blue = rabin2, slate = basic)
- Click a node to view function details in the right panel
- When Ghidra has not been run, a notice reads: "Showing lightweight function data. Run Ghidra for enriched call graph."

### Xrefs tab
A table of all cross-references across the artifact with source, target, and kind columns.
Supports filter-as-you-type. Shows up to 500 rows at a time.

The **Settings** page also shows a **Ghidra** card with enabled/configured status and a warning banner if Ghidra is not configured.

---

## 7. Function Explorer improvement

Before Ghidra analysis the Functions page shows:
- Basic function names from the lightweight extractor (heuristic or rabin2)
- No callers/callees, no decompiled code

After Ghidra analysis:
- Functions are re-enriched with call graph data and decompiled previews
- The function `source` field changes from `basic`/`rabin2` to `ghidra`
- `ghidra_status` changes to `completed`

---

## 8. LLM context

When you run `cancer explain function <function-id>`, Cancer automatically includes any available Ghidra enrichment in the prompt context:

- `decompiled_preview` (first 1200 chars of the decompiled C text)
- `callers` and `callees` lists
- `xrefs_from` and `xrefs_to` lists
- `ghidra_status` and `ghidra_warnings`

This gives the LLM significantly more signal than symbol names alone, particularly for complex or inlined functions.

---

## 9. Demo workflow (`--with-ghidra`)

The end-to-end demo script supports an optional Ghidra step:

```bash
python examples/demo-workflow/run_demo.py --with-ghidra
```

If Ghidra is not configured (`CANCER_GHIDRA_ENABLED` not set, or `CANCER_GHIDRA_HOME` missing), the script prints a clear skip message and continues without failing.

Dry-run preview:

```bash
python examples/demo-workflow/run_demo.py --dry-run --with-ghidra
```

---

## 10. Limitations

- Ghidra is optional and entirely local; Cancer does not ship or download Ghidra.
- Missing or misconfigured Ghidra silently falls back to the lightweight function extractor.
- Headless analysis on large binaries can take many minutes and uses significant RAM.
- The Ghidra scripts run inside Jython (Python 2.7 inside the JVM); they do not share the Cancer virtual environment.
- Cancer does not validate whether the Ghidra project already exists; running `analyze` twice re-creates the project directory.
- The integration is intended for **defensive, authorised research** only.

---

## 11. Troubleshooting

**`available: false` even though `CANCER_GHIDRA_HOME` is set**

Check `ghidra check` output warnings. Common causes:
- `CANCER_GHIDRA_ENABLED` is missing or set to `false`
- The path set in `CANCER_GHIDRA_HOME` does not contain `support/analyzeHeadless`
- Java is not on `PATH`

**Analysis times out**

Increase `CANCER_GHIDRA_TIMEOUT_SECONDS`. Default is 900 (15 minutes). Complex binaries may require 30+ minutes.

**`table already exists` error on repeated analysis**

This was a one-time bug fixed in `cancer.core.database`; upgrade to the latest version.

**API returns 400 "No Cancer project found"**

The API must run from inside a Cancer workspace directory (one that contains `.cancer/`). Run:

```bash
cd <your-workspace>
python -m cancer api serve
```

**Ghidra scripts fail inside Jython**

The scripts in `cancer/analyze/ghidra_scripts/` are Jython-compatible (Python 2.7). They do not import from the Cancer package. If a script fails, check `logs/ghidra.log` inside the artifact's Ghidra directory.
