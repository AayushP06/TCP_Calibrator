"""Deployment-readiness checks for internet-facing TCPTracker sensors.

This module is intentionally dependency-free (standard library only) so it can
run on a hardened host before any third-party package is installed. It performs
*static* validation of the deployment *configuration* and returns a structured
report; it never opens sockets, binds ports, reads packets, or contacts the
database.

Design goals, in order:

1. **Fail closed.** Anything ambiguous or unsafe yields a ``blocker`` or a
   ``warning``; the caller decides whether to proceed. The default posture is the
   read-only public dashboard.
2. **No surprise privileges.** Live packet capture must be explicitly requested.
   This module only *advises*; ``app.py`` enforces the opt-in.
3. **Actionable output.** Every finding names the environment variable or flag to
   change and why it matters.

The checks cover the deployment blockers called out in ``docs/PUBLIC_MODE.md``:
privileged capture, a hard database dependency at startup, TLS termination,
origin restrictions, secret strength, and retention disclosure.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Mapping

# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------

#: Minimum length we accept for the operator control token when control mode is on.
MIN_CONTROL_TOKEN_LENGTH = 24

#: Placeholder substrings that mean "still using the shipped example value".
_PLACEHOLDER_MARKERS = (
    "your-password",
    "xxxxxxxx",
    "changeme",
    "example.com",
    "replace-me",
)

#: Hosts that only ever serve a local operator, so TLS/HA concerns relax.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class Severity(str, Enum):
    """Ordered severity for a single finding."""

    INFO = "info"
    WARNING = "warning"
    BLOCKER = "blocker"


@dataclass(frozen=True)
class Finding:
    """One deployment-readiness observation."""

    key: str
    severity: Severity
    message: str
    remediation: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "key": self.key,
            "severity": self.severity.value,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class ReadinessReport:
    """Aggregated result of a readiness check."""

    findings: list[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def blockers(self) -> list[Finding]:
        return [f for f in self.findings if f.severity is Severity.BLOCKER]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity is Severity.WARNING]

    @property
    def ok(self) -> bool:
        """True only when no blocking finding was recorded."""
        return not self.blockers

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "blocker_count": len(self.blockers),
            "warning_count": len(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _truthy(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _is_public_origin(origin: str) -> bool:
    """Return True when ``origin`` is a specific, non-wildcard origin."""
    origin = origin.strip()
    if not origin or origin == "*":
        return False
    # Accept an explicit scheme://host[:port] form.
    return bool(re.match(r"^https?://[^\s/]+", origin))


def _is_non_loopback_bind(host: str) -> bool:
    host = (host or "").strip()
    if not host or host in _LOOPBACK_HOSTS:
        return False
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        # A DNS name or 0.0.0.0 — treat as non-loopback.
        return True


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


def check_capture_privileges(env: Mapping[str, str]) -> Finding:
    """Live capture is a privileged operation and must be explicitly enabled."""
    if _truthy(env.get("TCPT_ENABLE_CAPTURE"), default=False):
        return Finding(
            key="capture.enabled",
            severity=Severity.INFO,
            message="Live packet capture is enabled (TCPT_ENABLE_CAPTURE is set).",
            remediation=(
                "Confirm the process runs with only the capabilities it needs "
                "(CAP_NET_RAW on Linux, or a capture driver on Windows) and that "
                "the interface is the intended one."
            ),
        )
    return Finding(
        key="capture.disabled",
        severity=Severity.INFO,
        message=(
            "Live packet capture is disabled. The API serves stored/telemetry "
            "data only; no packets are sniffed."
        ),
        remediation=(
            "Set TCPT_ENABLE_CAPTURE=true only on a host you own, with capture "
            "privileges reviewed and an explicit interface selected."
        ),
    )


def check_database(env: Mapping[str, str]) -> Finding:
    """A missing database must degrade to read-only, never crash the API."""
    url = env.get("DATABASE_URL", "")
    if not url.strip():
        return Finding(
            key="database.absent",
            severity=Severity.INFO,
            message=(
                "DATABASE_URL is not set. The API will run read-only and return "
                "an empty alert history instead of failing to start."
            ),
            remediation=(
                "Provide DATABASE_URL to persist and serve alert history. Ensure "
                "the connection uses TLS (sslmode=require) and a least-privilege role."
            ),
        )
    if _looks_like_placeholder(url):
        return Finding(
            key="database.placeholder",
            severity=Severity.BLOCKER,
            message="DATABASE_URL still contains an example/placeholder value.",
            remediation="Replace DATABASE_URL with the real, secret connection string.",
        )
    return Finding(
        key="database.configured",
        severity=Severity.INFO,
        message="A PostgreSQL DATABASE_URL is configured.",
        remediation=(
            "Verify retention: store only the fields needed, and never persist "
            "payload bytes or full third-party IPs in public deployments."
        ),
    )


def check_control_mode(env: Mapping[str, str]) -> list[Finding]:
    """Validate the read-only vs. control-enabled posture and token strength."""
    findings: list[Finding] = []
    public_read_only = _truthy(env.get("TCPT_PUBLIC_READ_ONLY"), default=True)
    token = env.get("TCPT_TOKEN", "")

    if public_read_only:
        findings.append(
            Finding(
                key="control.read_only",
                severity=Severity.INFO,
                message="Public read-only mode is active (the safe default).",
            )
        )
        if token:
            findings.append(
                Finding(
                    key="control.token_unused",
                    severity=Severity.WARNING,
                    message=(
                        "TCPT_TOKEN is set but TCPT_PUBLIC_READ_ONLY is true, so "
                        "runtime control is disabled."
                    ),
                    remediation=(
                        "Remove TCPT_TOKEN in a public deployment, or set "
                        "TCPT_PUBLIC_READ_ONLY=false for a private operator dashboard."
                    ),
                )
            )
        return findings

    # Control mode requested — a strong token is mandatory.
    if not token:
        findings.append(
            Finding(
                key="control.token_missing",
                severity=Severity.BLOCKER,
                message=(
                    "TCPT_PUBLIC_READ_ONLY=false but no TCPT_TOKEN is configured; "
                    "runtime control would be rejected. The server stays read-only."
                ),
                remediation=(
                    "Set a high-entropy TCPT_TOKEN (at least "
                    f"{MIN_CONTROL_TOKEN_LENGTH} characters), or keep read-only mode."
                ),
            )
        )
    elif len(token) < MIN_CONTROL_TOKEN_LENGTH:
        findings.append(
            Finding(
                key="control.token_weak",
                severity=Severity.BLOCKER,
                message=(
                    f"TCPT_TOKEN is shorter than {MIN_CONTROL_TOKEN_LENGTH} "
                    "characters and is not safe for public exposure."
                ),
                remediation="Generate a long random token; never reuse a password.",
            )
        )
    elif _looks_like_placeholder(token):
        findings.append(
            Finding(
                key="control.token_placeholder",
                severity=Severity.BLOCKER,
                message="TCPT_TOKEN looks like an example value.",
                remediation="Replace TCPT_TOKEN with a freshly generated secret.",
            )
        )
    else:
        findings.append(
            Finding(
                key="control.enabled",
                severity=Severity.INFO,
                message="Control mode is enabled with a non-trivial token.",
                remediation=(
                    "Keep the token out of frontend source, query strings, and "
                    "browser storage; transmit it only over TLS."
                ),
            )
        )
    return findings


def check_origin(env: Mapping[str, str]) -> Finding:
    """An open CORS origin is fine locally but unsafe for a public sensor."""
    origin = env.get("ALLOWED_ORIGIN", "*")
    if origin.strip() in {"", "*"}:
        return Finding(
            key="cors.wildcard",
            severity=Severity.WARNING,
            message="ALLOWED_ORIGIN is '*' (any origin may call the API).",
            remediation=(
                "Set ALLOWED_ORIGIN to the dashboard's exact scheme://host once it "
                "is publicly reachable."
            ),
        )
    if _is_public_origin(origin):
        return Finding(
            key="cors.restricted",
            severity=Severity.INFO,
            message=f"ALLOWED_ORIGIN is restricted to a specific origin ({origin}).",
        )
    return Finding(
        key="cors.malformed",
        severity=Severity.WARNING,
        message=f"ALLOWED_ORIGIN={origin!r} is not an obvious scheme://host origin.",
        remediation="Use a full origin such as https://sensor.example.",
    )


def check_transport(host: str, env: Mapping[str, str]) -> Finding:
    """If the server binds off-loopback, it must sit behind TLS."""
    if not _is_non_loopback_bind(host):
        return Finding(
            key="transport.local",
            severity=Severity.INFO,
            message=f"Server binds to loopback ({host or 'localhost'}).",
        )
    if _truthy(env.get("TCPT_TLS_TERMINATED"), default=False):
        return Finding(
            key="transport.tls_ok",
            severity=Severity.INFO,
            message=(
                "Server binds off-loopback and TCPT_TLS_TERMINATED is set; TLS is "
                "terminated by the proxy in front."
            ),
            remediation="Verify the proxy enforces HTTPS, HSTS, and rate limits.",
        )
    return Finding(
        key="transport.insecure",
        severity=Severity.BLOCKER,
        message=(
            f"Server binds off-loopback ({host}) without confirming TLS termination."
        ),
        remediation=(
            "Terminate TLS at a reverse proxy and set TCPT_TLS_TERMINATED=true "
            "only after HTTPS, firewalling, and provider terms are verified."
        ),
    )


def check_ip_privacy(env: Mapping[str, str]) -> Finding:
    """Public responses should pseudonymize source addresses."""
    if env.get("TCPT_IP_HASH_KEY", "").strip():
        return Finding(
            key="privacy.hash_key_set",
            severity=Severity.INFO,
            message="Source IPs are HMAC-pseudonymized with TCPT_IP_HASH_KEY.",
            remediation="Keep the key secret; rotating it changes pseudonyms.",
        )
    return Finding(
        key="privacy.prefix_only",
        severity=Severity.INFO,
        message=(
            "No TCPT_IP_HASH_KEY set; source IPs are reduced to /24 (IPv4) or "
            "/64 (IPv6) prefixes in public responses."
        ),
        remediation=(
            "Set TCPT_IP_HASH_KEY for stable pseudonyms if you need to correlate "
            "alerts across restarts without revealing host addresses."
        ),
    )


def check_retention(env: Mapping[str, str]) -> Finding:
    """Force an explicit acknowledgement of the data-retention decision."""
    if _truthy(env.get("TCPT_RETENTION_REVIEWED"), default=False):
        return Finding(
            key="retention.acknowledged",
            severity=Severity.INFO,
            message="Data-retention handling has been explicitly reviewed.",
        )
    return Finding(
        key="retention.unreviewed",
        severity=Severity.WARNING,
        message="Retention/deletion policy for stored alerts has not been acknowledged.",
        remediation=(
            "Document retention and deletion, ensure no payload bytes are stored, "
            "then set TCPT_RETENTION_REVIEWED=true."
        ),
    )


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def assess_deployment(
    env: Mapping[str, str] | None = None,
    bind_host: str = "127.0.0.1",
) -> ReadinessReport:
    """Run every readiness check and return a structured report.

    Args:
        env: Environment mapping to evaluate. Defaults to ``os.environ``; passing
            an explicit mapping keeps the function pure and testable.
        bind_host: The host the server will bind to, used for the TLS check.

    Returns:
        A :class:`ReadinessReport`. Callers should refuse to expose the service
        publicly when ``report.ok`` is False.
    """
    source = os.environ if env is None else env
    report = ReadinessReport()

    report.add(check_capture_privileges(source))
    report.add(check_database(source))
    for finding in check_control_mode(source):
        report.add(finding)
    report.add(check_origin(source))
    report.add(check_transport(bind_host, source))
    report.add(check_ip_privacy(source))
    report.add(check_retention(source))
    return report


def format_report(report: ReadinessReport, *, stream=None) -> None:
    """Print a human-readable summary of a readiness report."""
    import sys

    out = sys.stdout if stream is None else stream
    status = "READY" if report.ok else "NOT READY"
    print(f"Deployment readiness: {status}", file=out)
    print(f"  blockers: {len(report.blockers)}  warnings: {len(report.warnings)}", file=out)
    for finding in report.findings:
        marker = {
            Severity.INFO: "  [ ok ]",
            Severity.WARNING: "  [warn]",
            Severity.BLOCKER: "  [STOP]",
        }[finding.severity]
        print(f"{marker} {finding.key}: {finding.message}", file=out)
        if finding.remediation and finding.severity is not Severity.INFO:
            print(f"         -> {finding.remediation}", file=out)


def build_env_template(env: Mapping[str, str] | None = None) -> str:
    """Render the recommended public-deployment environment block as text."""
    source = os.environ if env is None else env
    token = source.get("TCPT_TOKEN", "")
    lines: Iterable[str] = (
        "# --- Public sensor hardening (Phase 4) ---",
        "# Leave capture OFF unless this host is yours and capture privileges are reviewed.",
        "TCPT_ENABLE_CAPTURE=false",
        "# Public dashboard is read-only. Never enable control without a strong token.",
        "TCPT_PUBLIC_READ_ONLY=true",
        "# Prefer an HMAC key so public responses expose stable pseudonyms, not hosts.",
        "TCPT_IP_HASH_KEY=" + ("<set-a-secret>" if not token else "<keep-secret-out-of-repo>"),
        "# Set once TLS, firewall, provider terms, and retention are verified.",
        "TCPT_TLS_TERMINATED=false",
        "TCPT_RETENTION_REVIEWED=false",
        "ALLOWED_ORIGIN=https://sensor.example",
    )
    return "\n".join(lines) + "\n"
