"""Cancer Ghidra post-script: decompile all functions and write .c files.

Run via Ghidra Headless analyzeHeadless:
    -postScript export_decompiled.py <output_dir>

Outputs:
    <output_dir>/decompiled/fn_<address>.c  -- one file per function
    <output_dir>/decompiled/manifest.json   -- {written, warnings}

Functions that fail to decompile record a warning and continue.
"""

# ruff: noqa
# mypy: ignore-errors
from __future__ import print_function

import json
import os

try:
    from ghidra.app.decompiler import DecompInterface  # type: ignore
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
        print("[ERROR] export_decompiled.py requires one argument: <output_dir>")
        return

    output_dir = args[0]
    decompiled_dir = os.path.join(output_dir, "decompiled")
    if not os.path.isdir(decompiled_dir):
        os.makedirs(decompiled_dir)

    program = getCurrentProgram()  # noqa: F821
    listing = program.getListing()
    monitor = ConsoleTaskMonitor()

    decompiler = DecompInterface()
    decompiler.openProgram(program)

    written = 0
    warnings = []

    for func in listing.getFunctions(True):
        try:
            address = str(func.getEntryPoint())
            result = decompiler.decompileFunction(func, 30, monitor)
            if result is None or not result.decompileCompleted():
                warnings.append("Decompile incomplete for {}".format(func.getName()))
                continue
            markup = result.getCCodeMarkup()
            if markup is None:
                warnings.append("No C markup for {}".format(func.getName()))
                continue
            text = str(markup)
            safe_addr = address.replace(":", "_").replace("/", "_")
            out_path = os.path.join(decompiled_dir, "fn_{}.c".format(safe_addr))
            with open(out_path, "w") as fh:
                fh.write(text)
            written += 1
        except Exception as exc:  # noqa: BLE001
            warnings.append("Decompile error for {}: {}".format(func.getName(), exc))

    decompiler.dispose()

    manifest_path = os.path.join(decompiled_dir, "manifest.json")
    with open(manifest_path, "w") as fh:
        json.dump({"written": written, "warnings": warnings}, fh, indent=2)

    print("[INFO] Wrote {} decompiled files to {}".format(written, decompiled_dir))
    if warnings:
        for w in warnings:
            print("[WARN] {}".format(w))


if not _GHIDRA_ENV:
    def main():
        raise SystemExit("This script is intended for execution inside Ghidra Headless.")

    if __name__ == "__main__":
        main()