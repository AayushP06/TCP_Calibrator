#!/usr/bin/env bash
# scripts/run_baselines.sh
# Run industry baselines (iptables hashlimit, Suricata, Zeek) vs TCPTracker ML.
# Produces docs/results_baselines.json and docs/RESULTS_BASELINES.md.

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

exec "${PYTHON}" "${SCRIPT_DIR}/run_baselines.py" "$@"
