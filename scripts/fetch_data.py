#!/usr/bin/env python3
"""Fetch one approved dataset file and verify its exact size and SHA-256.

This command never selects a dataset or starts a download implicitly. The
operator must supply the exact canonical HTTPS URL, expected bytes, and hash.
Files are written only under data/raw/ and existing files are never replaced.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw"
LARGE_DOWNLOAD_BYTES = 1024**3
CHUNK_SIZE = 1024 * 1024
ALLOWED_HOSTS = (
    "unb.ca", "cicresearch.ca", "mawi.wide.ad.jp", "fukuda-lab.org",
    "research.unsw.edu.au", "unsw-my.sharepoint.com", "sharepoint.com",
    "stratosphereips.org", "mcfp.felk.cvut.cz",
)


def trusted_host(hostname: str) -> bool:
    host = hostname.lower().rstrip(".")
    return any(host == suffix or host.endswith("." + suffix) for suffix in ALLOWED_HOSTS)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Exact canonical HTTPS file URL")
    parser.add_argument("--sha256", required=True, help="Expected 64-character SHA-256")
    parser.add_argument("--expected-bytes", required=True, type=int)
    parser.add_argument("--output-name", required=True, help="Filename under data/raw/")
    parser.add_argument(
        "--owner-approved-large-download",
        action="store_true",
        help="Record that the owner approved this exact >1 GiB transfer.",
    )
    return parser.parse_args(argv)


def _validate(args: argparse.Namespace) -> tuple[urllib.request.Request, Path]:
    parsed = urllib.parse.urlparse(args.url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only direct HTTPS URLs are accepted")
    if not trusted_host(parsed.hostname):
        raise ValueError("URL host is not an approved dataset provider")
    if parsed.username or parsed.password:
        raise ValueError("Credentials must not be embedded in the URL")
    if len(args.sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in args.sha256):
        raise ValueError("--sha256 must contain exactly 64 hexadecimal characters")
    if args.expected_bytes <= 0:
        raise ValueError("--expected-bytes must be positive")
    if args.expected_bytes > LARGE_DOWNLOAD_BYTES and not args.owner_approved_large_download:
        raise ValueError(
            "This file exceeds 1 GiB. Obtain owner approval for this exact file, "
            "then pass --owner-approved-large-download."
        )

    name = Path(args.output_name)
    if name.name != args.output_name or args.output_name in {"", ".", ".."}:
        raise ValueError("--output-name must be a filename, not a path")
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    if ROOT not in RAW_DIR.resolve().parents:
        raise ValueError("data/raw resolves outside the repository")
    output = (RAW_DIR / name).resolve()
    if RAW_DIR.resolve() not in output.parents:
        raise ValueError("Output must remain under data/raw/")
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite existing file: {output}")
    request = urllib.request.Request(
        args.url,
        headers={"User-Agent": "TCPTracker-data-fetch/1.0", "Accept-Encoding": "identity"},
    )
    return request, output


def download(request: urllib.request.Request, output: Path, expected_size: int, expected_hash: str) -> None:
    temp_name: str | None = None
    digest = hashlib.sha256()
    total = 0
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            final = urllib.parse.urlparse(response.geturl())
            if final.scheme != "https":
                raise ValueError("Download redirected away from HTTPS; refusing transfer")
            if not final.hostname or not trusted_host(final.hostname):
                raise ValueError("Download redirected outside the approved dataset providers")
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=output.parent, prefix=".partial-", delete=False
            ) as partial:
                temp_name = partial.name
                while True:
                    chunk = response.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > expected_size:
                        raise ValueError("Response is larger than --expected-bytes")
                    partial.write(chunk)
                    digest.update(chunk)

        if total != expected_size:
            raise ValueError(f"Size mismatch: expected {expected_size}, received {total}")
        actual_hash = digest.hexdigest()
        if actual_hash.lower() != expected_hash.lower():
            raise ValueError(f"SHA-256 mismatch: expected {expected_hash}, received {actual_hash}")
        # A hard link is an atomic no-clobber publish on the same filesystem.
        # The partial file is created beside the destination for that reason.
        os.link(temp_name, output)
        os.remove(temp_name)
        temp_name = None
        print(f"Verified {output} ({total} bytes, sha256={actual_hash})")
    finally:
        if temp_name and os.path.exists(temp_name):
            os.remove(temp_name)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        request, output = _validate(args)
        download(request, output, args.expected_bytes, args.sha256)
    except (OSError, ValueError) as exc:
        print(f"fetch_data: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
