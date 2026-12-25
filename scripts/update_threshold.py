#!/usr/bin/env python3
"""Set the model threshold through the authenticated operator WebSocket."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from urllib.parse import urlparse


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="WebSocket URL, e.g. wss://sensor.example/ws")
    parser.add_argument("threshold", type=float, help="Value from 0.50 through 1.00")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    parsed = urlparse(args.url)
    if parsed.scheme not in {"ws", "wss"} or not parsed.hostname:
        print("update_threshold: URL must use ws:// or wss://", file=sys.stderr)
        return 2
    if not 0.50 <= args.threshold <= 1.00:
        print("update_threshold: threshold must be from 0.50 through 1.00", file=sys.stderr)
        return 2
    if parsed.scheme != "wss" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        print("update_threshold: use wss:// for remote connections", file=sys.stderr)
        return 2
    token = os.getenv("TCPT_TOKEN", "")
    if not token:
        print("update_threshold: set TCPT_TOKEN in the operator environment", file=sys.stderr)
        return 2

    try:
        from websockets.sync.client import connect

        with connect(args.url, open_timeout=10, close_timeout=5, max_size=4096) as websocket:
            websocket.send(json.dumps({
                "type": "UPDATE_THRESHOLD",
                "value": args.threshold,
                "token": token,
            }))
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                response = json.loads(websocket.recv(timeout=deadline - time.monotonic()))
                if response.get("type") == "THRESHOLD_UPDATED":
                    print(f"Threshold updated to {response['value']:.2f}")
                    break
            else:
                raise RuntimeError("server did not confirm the threshold update")
    except Exception as exc:
        print(f"update_threshold: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
