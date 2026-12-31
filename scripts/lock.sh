#!/usr/bin/env bash
# Refresh uv.lock and the hash-pinned requirement files that Docker and CI install from.
set -euo pipefail
cd "$(dirname "$0")/.."
uv lock "$@"
uv export --quiet --locked --no-emit-project --no-dev --all-extras -o requirements.txt
uv export --quiet --locked --no-emit-project --all-extras -o requirements-dev.txt
