#!/bin/sh
# Development setup from a checkout: locked Python environment and pinned engines.
set -eu
cd "$(dirname "$0")/.."
uv sync --frozen
uv run --frozen install-engines
