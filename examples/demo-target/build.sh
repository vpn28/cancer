#!/usr/bin/env bash
# build.sh — build the demo_parser toy target
#
# This script compiles the demo parser for local Cancer demo use.
# The resulting binary is intentionally unsafe toy code for local lab use only.
# Do not deploy it outside your local research environment.
set -euo pipefail

cd "$(dirname "$0")"

COMPILER="${CC:-cc}"

if ! command -v "$COMPILER" >/dev/null 2>&1; then
    for candidate in gcc clang cc; do
        if command -v "$candidate" >/dev/null 2>&1; then
            COMPILER="$candidate"
            break
        fi
    done
fi

if ! command -v "$COMPILER" >/dev/null 2>&1; then
    echo "Error: no C compiler found. Install gcc, clang, or cc." >&2
    exit 1
fi

echo "Compiler: $COMPILER"
"$COMPILER" -std=c11 -O2 -Wall -Wextra -Wpedantic demo_parser.c -o demo_parser
echo "Built: $(pwd)/demo_parser"
