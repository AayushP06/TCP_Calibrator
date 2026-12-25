#!/usr/bin/env bash
# scripts/preflight.sh
# Run the Phase 4 deployment-readiness gate before exposing the sensor.
# Never binds a port, sniffs packets, or contacts the database.
#
# Usage:
#   scripts/preflight.sh              # check defaults (loopback bind)
#   scripts/preflight.sh --host 0.0.0.0
#   scripts/preflight.sh --json       # machine-readable report for CI

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

PYTHON="${PYTHON:-python3}"
if ! command -v "${PYTHON}" &> /dev/null; then
    if command -v python &> /dev/null; then
        PYTHON="python"
    else
        echo "Error: python not found in PATH" >&2
        exit 1
    fi
fi

cd "${ROOT_DIR}"
exec "${PYTHON}" -m tcptracker.cli deploy "$@"
