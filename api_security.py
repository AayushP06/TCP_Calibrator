"""Small, dependency-free helpers for public API privacy and abuse controls."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import time
from collections import deque
from typing import Any


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


PUBLIC_READ_ONLY = _env_bool("TCPT_PUBLIC_READ_ONLY", True)
CONTROL_TOKEN = os.getenv("TCPT_TOKEN", "")
CONTROL_MODE_ENABLED = not PUBLIC_READ_ONLY and bool(CONTROL_TOKEN)
READ_ONLY_MODE = not CONTROL_MODE_ENABLED
IP_HASH_KEY = os.getenv("TCPT_IP_HASH_KEY", "").encode("utf-8")
MAX_WS_CLIENTS = max(1, int(os.getenv("TCPT_WS_MAX_CLIENTS", "100")))
WS_CONNECTIONS_PER_MINUTE = max(1, int(os.getenv("TCPT_WS_CONNECTIONS_PER_MINUTE", "10")))
WS_MESSAGES_PER_MINUTE = max(1, int(os.getenv("TCPT_WS_MESSAGES_PER_MINUTE", "30")))
WS_ALERTS_PER_MINUTE = max(1, int(os.getenv("TCPT_WS_ALERTS_PER_MINUTE", "120")))


def public_ip(value: str) -> str:
    """Return a stable keyed pseudonym or a network-prefix-only address."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "unknown"

    if IP_HASH_KEY:
        digest = hmac.new(IP_HASH_KEY, address.packed, hashlib.sha256).hexdigest()[:16]
        return f"h:{digest}"

    prefix = 24 if address.version == 4 else 64
    network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    return f"{network.network_address}/{prefix}"


def public_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Copy an alert and remove host-level source IP detail for public clients."""
    safe = dict(alert)
    safe["attacker_ip"] = public_ip(str(safe.get("attacker_ip", "")))
    return safe


def valid_control_token(candidate: Any) -> bool:
    """Require a configured secret and compare it without timing leakage."""
    return bool(CONTROL_TOKEN) and isinstance(candidate, str) and hmac.compare_digest(
        candidate, CONTROL_TOKEN
    )


class SlidingWindowLimiter:
    """Per-key sliding-window limiter with bounded memory."""

    def __init__(self, limit: int, window_seconds: float = 60.0, max_keys: int = 4096):
        self.limit = max(1, int(limit))
        self.window_seconds = max(0.1, float(window_seconds))
        self.max_keys = max(16, int(max_keys))
        self._events: dict[str, deque[float]] = {}
        self._checks = 0

    def allow(self, key: str, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else float(now)
        self._checks += 1
        if self._checks % 128 == 0 or len(self._events) > self.max_keys:
            self._prune(current)

        events = self._events.setdefault(key, deque())
        boundary = current - self.window_seconds
        while events and events[0] <= boundary:
            events.popleft()

        if len(events) >= self.limit:
            return False
        events.append(current)
        return True

    def _prune(self, now: float) -> None:
        boundary = now - self.window_seconds
        for key, events in list(self._events.items()):
            while events and events[0] <= boundary:
                events.popleft()
            if not events:
                del self._events[key]

        if len(self._events) > self.max_keys:
            oldest = sorted(
                self._events,
                key=lambda key: self._events[key][-1] if self._events[key] else now,
            )
            for key in oldest[: len(self._events) - self.max_keys]:
                self._events.pop(key, None)
