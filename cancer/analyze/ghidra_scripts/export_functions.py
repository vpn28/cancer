"""Cancer Ghidra post-script: export function summaries to functions.json.

Run via Ghidra Headless analyzeHeadless:
    -postScript export_functions.py <output_dir>

This script runs inside Ghidra's Jython (Python 2.7) environment.
It exports function metadata for each function in the program.
Decompilation failures for individual functions are recorded as warnings
and do not abort the export.

Safety note: This script is defensive research tooling only.
It does not generate exploit code or weaponised payloads.
"""

# ruff: noqa
# mypy: ignore-errors
from __future__ import print_function

import json
import os
import sys

# Ghidra Jython builtins
try:
    from ghidra.app.decompiler import DecompInterface  # type: ignore
    from ghidra.util.task import ConsoleTaskMonitor  # type: ignore
    _GHIDRA_ENV = True
except ImportError:
    _GHIDRA_ENV = False


def _decompile_function(decompiler, func, monitor):
    """Return decompiled C text for *func*, or None on failure."""
    try:
        result = decompiler.decompileFunction(func, 30, monitor)
        if result is not None and result.decompileCompleted():
            markup = result.getCCodeMarkup()
            if markup is not None:
                return str(markup)
    except Exception as exc:  # noqa: BLE001
        print("[WARN] decompile failed for {}: {}".format(func.getName(), exc))
    return None


def run():  # Ghidra calls run() for post-scripts
    if not _GHIDRA_ENV:
        print("[ERROR] This script must run inside Ghidra Headless.")
        return

    args = getScriptArgs()  # noqa: F821  -- Ghidra built-in
    if not args:
        print("[ERROR] export_functions.py requires one argument: <output_dir>")
        return

    output_dir = args[0]
    if not os.path.isdir(output_dir):
        os.makedirs(output_dir)

    program = getCurrentProgram()  # noqa: F821
    listing = program.getListing()
    monitor = ConsoleTaskMonitor()

    decompiler = DecompInterface()
    decompiler.openProgram(program)

    functions = []
    warnings = []

    for func in listing.getFunctions(True):
        try:
            name = str(func.getName())
            address = str(func.getEntryPoint())
            size_bytes = int(func.getBody().getNumAddresses())

            # Calls (callees)
            callees = []
            call_refs = func.getCalledFunctions(monitor)
            if call_refs:
                for callee in call_refs:
                    callees.append(str(callee.getName()))

            # Callers
            callers = []
            caller_refs = func.getCallingFunctions(monitor)
            if caller_refs:
                for caller in caller_refs:
                    callers.append(str(caller.getName()))

            # Referenced strings
            referenced_strings = []
            try:
                from ghidra.program.model.data import StringDataType  # type: ignore
                fm = program.getFunctionManager()
                body = func.getBody()
                addr_set = body
                for data_iter in listing.getData(addr_set, True):
                    dt = data_iter.getDataType()
                    if isinstance(dt, StringDataType):
                        value = data_iter.getValue()
                        if value:
                            referenced_strings.append(str(value))
            except Exception:  # noqa: BLE001
                pass

            # Decompile
            decompiled_preview = None
            decompiled_path = None
            try:
                decompiled_text = _decompile_function(decompiler, func, monitor)
                if decompiled_text:
                    safe_name = address.replace(":", "_").replace("/", "_")
                    decompiled_dir = os.path.join(output_dir, "decompiled")
                    if not os.path.isdir(decompiled_dir):
                        os.makedirs(decompiled_dir)
                    decompiled_filename = os.path.join(decompiled_dir, "fn_{}.c".format(safe_name))
                    with open(decompiled_filename, "w") as fh:
                        fh.write(decompiled_text)
                    decompiled_path = decompiled_filename
                    decompiled_preview = decompiled_text[:1200]
            except Exception as exc:  # noqa: BLE001
                warnings.append("Decompile failed for {}: {}".format(name, exc))

            functions.append({
                "name": name,
                "address": address,
                "size_bytes": size_bytes,
                "calls": callees,
                "callees": callees,
                "callers": callers,
                "referenced_strings": referenced_strings,
                "decompiled_path": decompiled_path,
                "decompiled_preview": decompiled_preview,
                "source": "ghidra",
                "ghidra_status": "completed",
                "ghidra_warnings": [],
            })
        except Exception as exc:  # noqa: BLE001
            warnings.append("Failed to export function at {}: {}".format(func.getEntryPoint(), exc))

    decompiler.dispose()

    out_path = os.path.join(output_dir, "functions.json")
    with open(out_path, "w") as fh:
        json.dump({"functions": functions, "warnings": warnings}, fh, indent=2)

    print("[INFO] Exported {} functions to {}".format(len(functions), out_path))
    if warnings:
        for w in warnings:
            print("[WARN] {}".format(w))


if not _GHIDRA_ENV:
    def main():
        raise SystemExit("This script is intended for execution inside Ghidra Headless.")

    if __name__ == "__main__":
        main()