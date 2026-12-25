"""Tests that the --threshold CLI flag is wired into both entry points.

These tests never start real sniffing or DB connections: scapy sniffing, the
model, and uvicorn are monkeypatched out. We only assert the CLI plumbing.
"""

import argparse
import sys
import types

import pytest


# ---------------------------------------------------------------------------
# live_detector.py
# ---------------------------------------------------------------------------
class TestLiveDetectorCLI:
    @pytest.fixture
    def detector(self, monkeypatch):
        """Import live_detector with model load + sniff neutralised."""
        import xgboost as xgb

        # Stub the model so import doesn't need a real fit/model file semantics.
        monkeypatch.setattr(xgb.XGBClassifier, "load_model", lambda self, path: self)

        # Import fresh (module does work at import time).
        sys.modules.pop("live_detector", None)
        import live_detector

        # Replace sniff so main() never actually captures packets.
        captured = {}

        def fake_sniff(**kwargs):
            captured.update(kwargs)

        monkeypatch.setattr(live_detector, "sniff", fake_sniff)
        return live_detector, captured

    def test_parser_has_threshold_flag(self, detector):
        mod, _ = detector
        ns = mod.build_arg_parser().parse_args([])
        assert ns.threshold == 0.95

    def test_parser_accepts_threshold(self, detector):
        mod, _ = detector
        ns = mod.build_arg_parser().parse_args(["--threshold", "0.88"])
        assert ns.threshold == 0.88

    def test_main_applies_threshold_to_config(self, detector, monkeypatch):
        import config
        monkeypatch.setattr(config, "STRICT_THRESHOLD", config.DEFAULT_THRESHOLD)
        mod, _ = detector
        mod.main(["--threshold", "0.77"])
        assert config.STRICT_THRESHOLD == 0.77

    def test_main_passes_iface_to_sniff(self, detector):
        mod, captured = detector
        mod.main(["--threshold", "0.80", "--iface", "eth0"])
        assert captured.get("iface") == "eth0"
        assert captured.get("store") is False
        assert captured.get("filter") == "tcp"

    def test_main_rejects_bad_threshold(self, detector):
        mod, _ = detector
        with pytest.raises(SystemExit):
            mod.main(["--threshold", "0.10"])


# ---------------------------------------------------------------------------
# app.py
# ---------------------------------------------------------------------------
class TestAppCLI:
    @pytest.fixture
    def app_module(self, monkeypatch):
        """Import app with model load, scapy, and DB neutralised."""
        import xgboost as xgb

        monkeypatch.setattr(xgb.XGBClassifier, "load_model", lambda self, path: self)

        # Prevent scapy import side effects / real sockets.
        fake_scapy = types.ModuleType("scapy.all")
        fake_scapy.sniff = lambda *a, **k: None
        fake_scapy.IP = object
        fake_scapy.TCP = object
        monkeypatch.setitem(sys.modules, "scapy", types.ModuleType("scapy"))
        monkeypatch.setitem(sys.modules, "scapy.all", fake_scapy)

        # psycopg2 is optional at import time for CLI-plumbing tests — stub it
        # (and its .pool submodule) so importing app.py never needs a DB driver.
        if "psycopg2" not in sys.modules:
            fake_psycopg2 = types.ModuleType("psycopg2")
            fake_pool = types.ModuleType("psycopg2.pool")
            fake_pool.ThreadedConnectionPool = object
            fake_psycopg2.pool = fake_pool
            monkeypatch.setitem(sys.modules, "psycopg2", fake_psycopg2)
            monkeypatch.setitem(sys.modules, "psycopg2.pool", fake_pool)

        sys.modules.pop("app", None)
        import app

        return app

    def test_parser_has_threshold_flag(self, app_module):
        ns = app_module.build_arg_parser().parse_args([])
        assert ns.threshold == 0.95

    def test_parser_accepts_threshold_and_host_port(self, app_module):
        ns = app_module.build_arg_parser().parse_args(
            ["--threshold", "0.91", "--host", "127.0.0.1", "--port", "9000"]
        )
        assert ns.threshold == 0.91
        assert ns.host == "127.0.0.1"
        assert ns.port == 9000

    def test_default_threshold_reads_from_config(self, app_module):
        import config
        assert app_module.STRICT_THRESHOLD == config.STRICT_THRESHOLD

    def test_main_applies_threshold_and_launches_uvicorn(self, app_module, monkeypatch):
        import config
        monkeypatch.setattr(config, "STRICT_THRESHOLD", config.DEFAULT_THRESHOLD)

        run_kwargs = {}
        fake_uvicorn = types.ModuleType("uvicorn")
        fake_uvicorn.run = lambda *a, **k: run_kwargs.update(k, args=a)
        monkeypatch.setitem(sys.modules, "uvicorn", fake_uvicorn)

        app_module.main(["--threshold", "0.83"])

        assert config.STRICT_THRESHOLD == 0.83
        assert app_module.STRICT_THRESHOLD == 0.83
        # Phase 4: the default bind host is loopback so a public sensor is never
        # exposed by accident; exposing requires an explicit --host + TLS.
        assert run_kwargs["host"] == "127.0.0.1"
        assert run_kwargs["port"] == 8000

    def test_main_rejects_bad_threshold(self, app_module):
        with pytest.raises(SystemExit):
            app_module.main(["--threshold", "0.10"])
