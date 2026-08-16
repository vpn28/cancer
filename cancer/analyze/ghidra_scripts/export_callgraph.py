"""Cancer Ghidra post-script: export call graph edges to callgraph.json.

Run via Ghidra Headless analyzeHeadless:
    -postScript export_callgraph.py <output_dir>

Outputs:
    <output_dir>/callgraph.json  -- {"edges": [{"source": <name>, "target": <name>}]}
"""

# ruff: noqa
# mypy: ignore-errors
from __future__ import print_function

import json
import os

try:
    from ghidra.util.task import ConsoleTaskMonitor  # type: ignore
    _GHIDRA_ENV = True
except ImportError:
    _GHIDRA_ENV = False


def run():
    if not _GHIDRA_ENV:
        print("[ERROR] This script must run inside Ghidra Headless.")
        return

    args = getScriptArgs()  # noqa: F821
    if not args:
        print("[ERROR] export_callgraph.py requires one argument: <output_dir>")
        return

    output_dir = args[0]
    if not os.path.isdir(output_dir):
        os.makedirs(output_dir)

    program = getCurrentProgram()  # noqa: F821
    listing = program.getListing()
    monitor = ConsoleTaskMonitor()

    edges = []
    warnings = []

    for func in listing.getFunctions(True):
        try:
            caller_name = str(func.getName())
            called = func.getCalledFunctions(monitor)
            if called:
                for callee in called:
                    edges.append({
                        "source": caller_name,
                        "target": str(callee.getName()),
                    })
        except Exception as exc:  # noqa: BLE001
            warnings.append("Callgraph failed for {}: {}".format(func.getName(), exc))

    out_path = os.path.join(output_dir, "callgraph.json")
    with open(out_path, "w") as fh:
        json.dump({"edges": edges, "warnings": warnings}, fh, indent=2)

    print("[INFO] Exported {} call graph edges to {}".format(len(edges), out_path))


if not _GHIDRA_ENV:
    def main():
        raise SystemExit("This script is intended for execution inside Ghidra Headless.")

    if __name__ == "__main__":
        main()