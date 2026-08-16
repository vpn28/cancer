"""Cancer Ghidra post-script: export defined strings to strings.json.

Run via Ghidra Headless analyzeHeadless:
    -postScript export_strings.py <output_dir>

Outputs:
    <output_dir>/strings.json  -- {"strings": [...]}
"""

# ruff: noqa
# mypy: ignore-errors
from __future__ import print_function

import json
import os

try:
    from ghidra.program.model.data import StringDataType, UnicodeDataType  # type: ignore
    _GHIDRA_ENV = True
except ImportError:
    _GHIDRA_ENV = False


def run():
    if not _GHIDRA_ENV:
        print("[ERROR] This script must run inside Ghidra Headless.")
        return

    args = getScriptArgs()  # noqa: F821
    if not args:
        print("[ERROR] export_strings.py requires one argument: <output_dir>")
        return

    output_dir = args[0]
    if not os.path.isdir(output_dir):
        os.makedirs(output_dir)

    program = getCurrentProgram()  # noqa: F821
    listing = program.getListing()

    strings = []
    warnings = []
    seen = set()

    try:
        for data in listing.getDefinedData(True):
            try:
                dt = data.getDataType()
                if isinstance(dt, (StringDataType, UnicodeDataType)):
                    value = data.getValue()
                    if value:
                        text = str(value).strip()
                        if text and text not in seen and len(text) >= 4:
                            seen.add(text)
                            strings.append(text)
            except Exception:  # noqa: BLE001
                pass
    except Exception as exc:  # noqa: BLE001
        warnings.append("String iteration failed: {}".format(exc))

    out_path = os.path.join(output_dir, "strings.json")
    with open(out_path, "w") as fh:
        json.dump({"strings": strings, "warnings": warnings}, fh, indent=2)

    print("[INFO] Exported {} strings to {}".format(len(strings), out_path))


if not _GHIDRA_ENV:
    def main():
        raise SystemExit("This script is intended for execution inside Ghidra Headless.")

    if __name__ == "__main__":
        main()