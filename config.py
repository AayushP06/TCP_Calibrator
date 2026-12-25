"""
Shared configuration for TCPTracker.

Both entry points (``app.py`` running the FastAPI server and
``live_detector.py`` running the standalone sniffer) import from here so the
detection threshold is validated and bounded identically everywhere.

The runtime threshold is exposed as a module-level global because it is mutated
at runtime:
  * by the CLI ``--threshold`` flag at start-up, and
  * by ``app.py``'s WebSocket ``UPDATE_THRESHOLD`` message.
"""

from __future__ import annotations

import argparse

# Guard-rails: detection can never be fully disabled, and never made trivially
# trigger-happy. Matches the clamp enforced in app.py's websocket handler.
MIN_THRESHOLD: float = 0.50
MAX_THRESHOLD: float = 1.00
DEFAULT_THRESHOLD: float = 0.95

# Mutable module-level state, read by the detection hot paths.
STRICT_THRESHOLD: float = DEFAULT_THRESHOLD


class ThresholdError(ValueError):
    """Raised when a threshold value is outside the allowed range."""


def clamp_threshold(value: float) -> float:
    """
    Clamp ``value`` into ``[MIN_THRESHOLD, MAX_THRESHOLD]``.

    Used for values that arrive from untrusted sources (CLI typos, WebSocket
    payloads) where clamping is friendlier than raising.
    """
    return max(MIN_THRESHOLD, min(MAX_THRESHOLD, float(value)))


def validate_threshold(value: str) -> float:
    """
    ``argparse`` ``type=`` callable for ``--threshold``.

    Parses ``value`` to a float and rejects anything outside the allowed range
    with a helpful message. Raises ``argparse.ArgumentTypeError`` (which argparse
    turns into a clean CLI error) so a bad flag fails fast at start-up.
    """
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            f"threshold must be a number, got {value!r}"
        )
    if not (MIN_THRESHOLD <= parsed <= MAX_THRESHOLD):
        raise argparse.ArgumentTypeError(
            f"threshold must be between {MIN_THRESHOLD:.2f} and "
            f"{MAX_THRESHOLD:.2f} (got {parsed:.2f})"
        )
    return parsed


def set_threshold(value: float) -> float:
    """
    Set the process-wide ``STRICT_THRESHOLD`` after clamping.

    Returns the value actually applied so callers can log/echo it.
    """
    global STRICT_THRESHOLD
    STRICT_THRESHOLD = clamp_threshold(value)
    return STRICT_THRESHOLD


def add_threshold_argument(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Register the shared ``--threshold`` flag on ``parser``."""
    parser.add_argument(
        "--threshold",
        type=validate_threshold,
        default=DEFAULT_THRESHOLD,
        metavar="FLOAT",
        help=(
            "Detection confidence threshold in "
            f"[{MIN_THRESHOLD:.2f}, {MAX_THRESHOLD:.2f}] "
            f"(default: {DEFAULT_THRESHOLD:.2f}). "
            "An alert fires when the model's malicious-class probability "
            "meets or exceeds this value."
        ),
    )
    return parser


def parse_threshold_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse argv for the shared threshold flag (used by both entry points)."""
    parser = argparse.ArgumentParser(add_help=True)
    add_threshold_argument(parser)
    return parser.parse_args(argv)
