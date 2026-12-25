"""Tests for deployment-readiness checks (`tcptracker/hardening.py`)."""

import io

from tcptracker.hardening import (
    Finding,
    ReadinessReport,
    Severity,
    assess_deployment,
    build_env_template,
    check_capture_privileges,
    check_control_mode,
    check_database,
    check_ip_privacy,
    check_origin,
    check_retention,
    check_transport,
    format_report,
)


def _keys(report: ReadinessReport) -> set[str]:
    return {f.key for f in report.findings}


# ---------------------------------------------------------------------------
# A safe default configuration should be READY with no blockers.
# ---------------------------------------------------------------------------
class TestSafeDefaults:
    def test_loopback_readonly_defaults_are_ready(self):
        env = {
            "TCPT_PUBLIC_READ_ONLY": "true",
            "ALLOWED_ORIGIN": "https://sensor.example",
            "TCPT_RETENTION_REVIEWED": "true",
        }
        report = assess_deployment(env, bind_host="127.0.0.1")
        assert report.ok
        assert report.blockers == []
        assert "capture.disabled" in _keys(report)
        assert "transport.local" in _keys(report)

    def test_capture_off_by_default(self):
        finding = check_capture_privileges({})
        assert finding.severity is Severity.INFO
        assert finding.key == "capture.disabled"

    def test_capture_on_is_reported(self):
        finding = check_capture_privileges({"TCPT_ENABLE_CAPTURE": "true"})
        assert finding.key == "capture.enabled"
        assert finding.severity is Severity.INFO


# ---------------------------------------------------------------------------
# Database handling: absent = info, placeholder = blocker.
# ---------------------------------------------------------------------------
class TestDatabase:
    def test_absent_database_is_not_a_blocker(self):
        finding = check_database({})
        assert finding.severity is Severity.INFO
        assert finding.key == "database.absent"

    def test_placeholder_database_blocks(self):
        finding = check_database({"DATABASE_URL": "postgresql://u:your-password@h/db"})
        assert finding.severity is Severity.BLOCKER
        assert finding.key == "database.placeholder"

    def test_real_database_ok(self):
        finding = check_database(
            {"DATABASE_URL": "postgresql://u:s3cret@db.internal:5432/postgres?sslmode=require"}
        )
        assert finding.key == "database.configured"
        assert finding.severity is Severity.INFO


# ---------------------------------------------------------------------------
# Control mode / token strength.
# ---------------------------------------------------------------------------
class TestControlMode:
    def test_read_only_default(self):
        findings = check_control_mode({"TCPT_PUBLIC_READ_ONLY": "true"})
        assert any(f.key == "control.read_only" for f in findings)
        assert not any(f.severity is Severity.BLOCKER for f in findings)

    def test_control_without_token_blocks(self):
        findings = check_control_mode({"TCPT_PUBLIC_READ_ONLY": "false"})
        assert any(f.key == "control.token_missing" and f.severity is Severity.BLOCKER for f in findings)

    def test_control_with_weak_token_blocks(self):
        findings = check_control_mode(
            {"TCPT_PUBLIC_READ_ONLY": "false", "TCPT_TOKEN": "short"}
        )
        assert any(f.key == "control.token_weak" and f.severity is Severity.BLOCKER for f in findings)

    def test_control_with_strong_token_ok(self):
        findings = check_control_mode(
            {
                "TCPT_PUBLIC_READ_ONLY": "false",
                "TCPT_TOKEN": "a" * 40,
            }
        )
        assert any(f.key == "control.enabled" for f in findings)
        assert not any(f.severity is Severity.BLOCKER for f in findings)

    def test_unused_token_warns_in_read_only(self):
        findings = check_control_mode(
            {"TCPT_PUBLIC_READ_ONLY": "true", "TCPT_TOKEN": "a" * 40}
        )
        assert any(f.key == "control.token_unused" and f.severity is Severity.WARNING for f in findings)


# ---------------------------------------------------------------------------
# CORS origin.
# ---------------------------------------------------------------------------
class TestOrigin:
    def test_wildcard_warns(self):
        assert check_origin({"ALLOWED_ORIGIN": "*"}).severity is Severity.WARNING

    def test_specific_origin_ok(self):
        assert check_origin({"ALLOWED_ORIGIN": "https://dash.example"}).severity is Severity.INFO

    def test_malformed_warns(self):
        assert check_origin({"ALLOWED_ORIGIN": "dash.example"}).severity is Severity.WARNING


# ---------------------------------------------------------------------------
# Transport / TLS.
# ---------------------------------------------------------------------------
class TestTransport:
    def test_loopback_ok(self):
        assert check_transport("127.0.0.1", {}).key == "transport.local"

    def test_public_bind_without_tls_blocks(self):
        finding = check_transport("0.0.0.0", {})
        assert finding.key == "transport.insecure"
        assert finding.severity is Severity.BLOCKER

    def test_public_bind_with_tls_ok(self):
        finding = check_transport("0.0.0.0", {"TCPT_TLS_TERMINATED": "true"})
        assert finding.key == "transport.tls_ok"
        assert finding.severity is Severity.INFO

    def test_public_dns_name_without_tls_blocks(self):
        assert check_transport("sensor.example", {}).severity is Severity.BLOCKER


# ---------------------------------------------------------------------------
# IP privacy + retention.
# ---------------------------------------------------------------------------
class TestPrivacyAndRetention:
    def test_prefix_only_when_no_key(self):
        assert check_ip_privacy({}).key == "privacy.prefix_only"

    def test_hash_key_info(self):
        assert check_ip_privacy({"TCPT_IP_HASH_KEY": "k"}).key == "privacy.hash_key_set"

    def test_retention_unreviewed_warns(self):
        assert check_retention({}).severity is Severity.WARNING

    def test_retention_acknowledged(self):
        assert check_retention({"TCPT_RETENTION_REVIEWED": "true"}).key == "retention.acknowledged"


# ---------------------------------------------------------------------------
# Aggregation + reporting.
# ---------------------------------------------------------------------------
class TestAggregation:
    def test_public_exposure_flags_multiple_blockers(self):
        env = {
            "TCPT_PUBLIC_READ_ONLY": "false",  # no token
            "ALLOWED_ORIGIN": "*",
        }
        report = assess_deployment(env, bind_host="0.0.0.0")
        assert not report.ok
        keys = _keys(report)
        assert "control.token_missing" in keys
        assert "transport.insecure" in keys
        assert report.to_dict()["blocker_count"] == len(report.blockers)

    def test_format_report_runs(self):
        report = assess_deployment({}, bind_host="127.0.0.1")
        buffer = io.StringIO()
        format_report(report, stream=buffer)
        text = buffer.getvalue()
        assert "Deployment readiness" in text
        assert "capture.disabled" in text

    def test_env_template_is_documented(self):
        template = build_env_template({})
        assert "TCPT_ENABLE_CAPTURE=false" in template
        assert "TCPT_PUBLIC_READ_ONLY=true" in template

    def test_report_to_dict_roundtrip(self):
        report = ReadinessReport(findings=[Finding("x", Severity.INFO, "msg")])
        payload = report.to_dict()
        assert payload["ok"] is True
        assert payload["findings"][0]["key"] == "x"
        assert payload["findings"][0]["severity"] == "info"
