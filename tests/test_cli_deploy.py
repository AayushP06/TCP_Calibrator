"""Tests for the `deploy` readiness subcommand in `tcptracker/cli.py`.

These never start the server, bind a port, sniff packets, or contact a database:
the command only reads configuration and prints/returns a report.
"""

import json

import pytest

from tcptracker import cli


def _clean_env(monkeypatch):
    """Remove every Phase 4 variable so defaults apply, then isolate process env."""
    for name in (
        "DATABASE_URL",
        "TCPT_ENABLE_CAPTURE",
        "TCPT_PUBLIC_READ_ONLY",
        "TCPT_TOKEN",
        "TCPT_TLS_TERMINATED",
        "TCPT_RETENTION_REVIEWED",
        "TCPT_IP_HASH_KEY",
        "ALLOWED_ORIGIN",
    ):
        monkeypatch.delenv(name, raising=False)


class TestDeployCommand:
    def test_default_loopback_is_ready(self, monkeypatch, capsys):
        _clean_env(monkeypatch)
        code = cli.main(["deploy"])
        out = capsys.readouterr().out
        assert code == 0
        assert "READY" in out

    def test_public_bind_without_tls_is_not_ready(self, monkeypatch, capsys):
        _clean_env(monkeypatch)
        code = cli.main(["deploy", "--host", "0.0.0.0"])
        out = capsys.readouterr().out
        assert code == 1
        assert "transport.insecure" in out

    def test_public_bind_with_tls_is_ready(self, monkeypatch, capsys):
        _clean_env(monkeypatch)
        monkeypatch.setenv("TCPT_TLS_TERMINATED", "true")
        code = cli.main(["deploy", "--host", "0.0.0.0"])
        assert code == 0

    def test_json_report_is_valid(self, monkeypatch, capsys):
        _clean_env(monkeypatch)
        code = cli.main(["deploy", "--json"])
        payload = json.loads(capsys.readouterr().out)
        assert code == 0
        assert payload["ok"] is True
        assert "findings" in payload

    def test_json_reports_blockers(self, monkeypatch, capsys):
        _clean_env(monkeypatch)
        monkeypatch.setenv("TCPT_PUBLIC_READ_ONLY", "false")  # no token -> blocker
        code = cli.main(["deploy", "--host", "0.0.0.0", "--json"])
        payload = json.loads(capsys.readouterr().out)
        assert code == 1
        assert payload["ok"] is False
        assert payload["blocker_count"] >= 1

    def test_placeholder_database_blocks(self, monkeypatch, capsys):
        _clean_env(monkeypatch)
        monkeypatch.setenv(
            "DATABASE_URL", "postgresql://postgres:your-password@db.x.supabase.co/postgres"
        )
        code = cli.main(["deploy"])
        out = capsys.readouterr().out
        assert code == 1
        assert "database.placeholder" in out

    def test_emit_env_writes_template(self, monkeypatch, tmp_path, capsys):
        _clean_env(monkeypatch)
        target = tmp_path / "deploy.env"
        code = cli.main(["deploy", "--emit-env", str(target)])
        assert code == 0
        text = target.read_text(encoding="utf-8")
        assert "TCPT_ENABLE_CAPTURE=false" in text
        assert "TCPT_PUBLIC_READ_ONLY=true" in text

    def test_deploy_registered_in_help(self, capsys):
        with pytest.raises(SystemExit):
            cli.main(["--help"])
        out = capsys.readouterr().out
        assert "deploy" in out
