"""Tests for the Phase 4 deployment hardening in `app.py`.

These tests exercise the *degraded* code paths that make the sensor deployable:
a missing database must not crash startup, and privileged capture must be
opt-in. They do not bind a port, sniff packets, or open a database connection.
"""

import pytest

import app as app_module


# ---------------------------------------------------------------------------
# Database is optional: init_db() returns False instead of raising when
# DATABASE_URL is absent.
# ---------------------------------------------------------------------------
class TestDatabaseOptional:
    def test_init_db_without_url_returns_false(self, monkeypatch):
        monkeypatch.delenv("DATABASE_URL", raising=False)
        assert app_module.init_db() is False

    def test_init_db_placeholder_url_returns_false(self, monkeypatch):
        # A placeholder URL will fail to connect; init_db must swallow it.
        monkeypatch.setenv(
            "DATABASE_URL",
            "postgresql://postgres:your-password@127.0.0.1:1/postgres",
        )
        assert app_module.init_db() is False

    def test_alert_history_empty_without_pool(self, monkeypatch):
        monkeypatch.setattr(app_module, "_pg_pool", None, raising=False)
        assert app_module.get_alert_history() == []


# ---------------------------------------------------------------------------
# Capture is opt-in and surfaced in the health payload.
# ---------------------------------------------------------------------------
class TestCaptureOptIn:
    def test_capture_disabled_by_default(self, monkeypatch):
        monkeypatch.setattr(app_module, "CAPTURE_ENABLED", False)
        assert app_module.health_check()["capture_enabled"] is False

    def test_capture_flag_enables(self, monkeypatch):
        monkeypatch.setattr(app_module, "CAPTURE_ENABLED", True)
        assert app_module.health_check()["capture_enabled"] is True


# ---------------------------------------------------------------------------
# Health endpoint never leaks the threshold in read-only mode.
# ---------------------------------------------------------------------------
class TestHealthPrivacy:
    def test_health_hides_threshold_when_read_only(self, monkeypatch):
        monkeypatch.setattr(app_module.api_security, "READ_ONLY_MODE", True)
        monkeypatch.setattr(app_module.api_security, "CONTROL_MODE_ENABLED", False)
        payload = app_module.health_check()
        assert "threshold" not in payload
        assert payload["mode"] == "read-only"
        assert payload["status"] == "ok"


# ---------------------------------------------------------------------------
# CLI flags.
# ---------------------------------------------------------------------------
class TestCli:
    def test_check_flag_is_registered(self):
        parser = app_module.build_arg_parser()
        args = parser.parse_args(["--check"])
        assert args.check is True

    def test_capture_flag_is_registered(self):
        parser = app_module.build_arg_parser()
        args = parser.parse_args(["--capture"])
        assert args.capture is True

    def test_default_host_is_loopback(self):
        parser = app_module.build_arg_parser()
        args = parser.parse_args([])
        assert args.host == "127.0.0.1"

    def test_check_exits_zero_on_safe_config(self, monkeypatch):
        monkeypatch.setenv("TCPT_PUBLIC_READ_ONLY", "true")
        monkeypatch.setenv("ALLOWED_ORIGIN", "https://sensor.example")
        monkeypatch.setenv("TCPT_RETENTION_REVIEWED", "true")
        with pytest.raises(SystemExit) as exc:
            app_module.main(["--check", "--host", "127.0.0.1"])
        assert exc.value.code == 0

    def test_check_exits_nonzero_on_public_bind_without_tls(self, monkeypatch):
        monkeypatch.setenv("TCPT_PUBLIC_READ_ONLY", "true")
        monkeypatch.delenv("TCPT_TLS_TERMINATED", raising=False)
        with pytest.raises(SystemExit) as exc:
            app_module.main(["--check", "--host", "0.0.0.0"])
        assert exc.value.code == 1
