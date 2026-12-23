#!/bin/sh
# Build the wheel and sdist into dist/ with the pinned build backend, and prove that the
# wheel installs and runs on its own.
set -eu
cd "$(dirname "$0")/.."
rm -rf dist
version="$(uv run -q --frozen python build_tools/release.py current)"
uv build --build-constraints build_tools/build-constraints.txt --require-hashes --out-dir dist
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
uv export -q --frozen --no-dev --no-emit-project --no-hashes -o "$scratch/constraints.txt"
uv venv -q "$scratch/venv"
uv pip install -q --python "$scratch/venv" -c "$scratch/constraints.txt" dist/*.whl
cd "$scratch"
"$scratch/venv/bin/caliper" version | grep -F "$version"
"$scratch/venv/bin/caliper" schema > /dev/null
# Exits non-zero unless the shipped engine lock can be read.
CALIPER_ENGINE_DIR="$scratch/engine" "$scratch/venv/bin/install-engines" --list
