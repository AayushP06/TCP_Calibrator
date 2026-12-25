#!/usr/bin/env bash
# scripts/fetch_data.sh
# Controlled dataset downloader wrapping scripts/fetch_data.py
# Fails safely unless URL, SHA-256, expected bytes, and output filename are provided.
# Files > 1 GiB require explicit owner approval via --owner-approved-large-download.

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

exec "${PYTHON}" "${SCRIPT_DIR}/fetch_data.py" "$@"
