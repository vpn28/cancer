"""Cancer Ghidra post-script: export cross-references to xrefs.json.

Run via Ghidra Headless analyzeHeadless:
    -postScript export_xrefs.py <output_dir>

Outputs:
    <output_dir>/xrefs.json  -- {"xrefs": [{"source": <addr>, "target": <addr>, "type": <str>}]}
"""

# ruff: noqa
# mypy: ignore-errors
from __future__ import print_function

import json
import os

try:
    _GHIDRA_ENV = True
    # Probe for Ghidra environment
    import __main__ as _ghidra_main  # noqa: F401
except ImportError:
    _GHIDRA_ENV = False


def run():
    if not _GHIDRA_ENV:
        print("[ERROR] This script must run inside Ghidra Headless.")
        return

    args = getScriptArgs()  # noqa: F821
    if not args:
        print("[ERROR] export_xrefs.py requires one argument: <output_dir>")
        return

    output_dir = args[0]
    if not os.path.isdir(output_dir):
        os.makedirs(output_dir)

    program = getCurrentProgram()  # noqa: F821
    listing = program.getListing()
    ref_manager = program.getReferenceManager()

    xrefs = []
    warnings = []

    for func in listing.getFunctions(True):
        try:
            entry = func.getEntryPoint()
            refs = ref_manager.getReferencesTo(entry)
            for ref in refs:
                try:
                    ref_type = ref.getReferenceType()
                    if ref_type.isCall() or ref_type.isJump() or ref_type.isData():
                        xrefs.append({
                            "source": str(ref.getFromAddress()),
                            "target": str(entry),
                            "type": str(ref_type),
                        })
                except Exception:  # noqa: BLE001
                    pass
        except Exception as exc:  # noqa: BLE001
            warnings.append("Xref failed for {}: {}".format(func.getName(), exc))

    out_path = os.path.join(output_dir, "xrefs.json")
    with open(out_path, "w") as fh:
        json.dump({"xrefs": xrefs, "warnings": warnings}, fh, indent=2)

    print("[INFO] Exported {} xrefs to {}".format(len(xrefs), out_path))


if not _GHIDRA_ENV:
    def main():
        raise SystemExit("This script is intended for execution inside Ghidra Headless.")

    if __name__ == "__main__":
        main()