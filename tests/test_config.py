"""Tests for the shared threshold configuration (`config.py`)."""

import argparse

import pytest

import config


@pytest.fixture(autouse=True)
def restore_threshold():
    """Snapshot and restore the module global so tests don't leak state."""
    original = config.STRICT_THRESHOLD
    yield
    config.STRICT_THRESHOLD = original


# ---------------------------------------------------------------------------
# validate_threshold
# ---------------------------------------------------------------------------
class TestValidateThreshold:
    def test_accepts_valid_value(self):
        assert config.validate_threshold("0.90") == 0.90

    def test_accepts_inclusive_bounds(self):
        assert config.validate_threshold("0.50") == config.MIN_THRESHOLD
        assert config.validate_threshold("1.00") == config.MAX_THRESHOLD

    def test_accepts_float_object(self):
        assert config.validate_threshold(0.75) == 0.75

    @pytest.mark.parametrize("bad", ["0.49", "1.01", "0", "-1", "2"])
    def test_rejects_out_of_range(self, bad):
        with pytest.raises(argparse.ArgumentTypeError):
            config.validate_threshold(bad)

    @pytest.mark.parametrize("bad", ["abc", "", "0.9x", None])
    def test_rejects_non_numeric(self, bad):
        with pytest.raises(argparse.ArgumentTypeError):
            config.validate_threshold(bad)

    def test_error_message_mentions_range(self):
        with pytest.raises(argparse.ArgumentTypeError) as exc:
            config.validate_threshold("0.20")
        assert "0.50" in str(exc.value) and "1.00" in str(exc.value)


# ---------------------------------------------------------------------------
# clamp_threshold
# ---------------------------------------------------------------------------
class TestClampThreshold:
    @pytest.mark.parametrize(
        "value,expected",
        [
            (0.10, config.MIN_THRESHOLD),
            (-5.0, config.MIN_THRESHOLD),
            (1.50, config.MAX_THRESHOLD),
            (99.0, config.MAX_THRESHOLD),
            (0.50, 0.50),
            (0.95, 0.95),
            (1.00, 1.00),
        ],
    )
    def test_clamps_into_range(self, value, expected):
        assert config.clamp_threshold(value) == expected


# ---------------------------------------------------------------------------
# set_threshold
# ---------------------------------------------------------------------------
class TestSetThreshold:
    def test_sets_and_returns_value(self):
        assert config.set_threshold(0.80) == 0.80
        assert config.STRICT_THRESHOLD == 0.80

    def test_clamps_when_setting(self):
        assert config.set_threshold(0.10) == config.MIN_THRESHOLD
        assert config.STRICT_THRESHOLD == config.MIN_THRESHOLD

    def test_default_matches_config(self):
        assert config.DEFAULT_THRESHOLD == 0.95


# ---------------------------------------------------------------------------
# argparse integration
# ---------------------------------------------------------------------------
class TestArgumentParsing:
    def test_default_when_flag_absent(self):
        args = config.parse_threshold_args([])
        assert args.threshold == config.DEFAULT_THRESHOLD

    def test_explicit_value(self):
        args = config.parse_threshold_args(["--threshold", "0.85"])
        assert args.threshold == 0.85

    def test_out_of_range_exits(self):
        with pytest.raises(SystemExit):
            config.parse_threshold_args(["--threshold", "0.1"])

    def test_non_numeric_exits(self):
        with pytest.raises(SystemExit):
            config.parse_threshold_args(["--threshold", "high"])

    def test_flag_registered_by_helper(self):
        parser = argparse.ArgumentParser()
        config.add_threshold_argument(parser)
        ns = parser.parse_args(["--threshold", "0.99"])
        assert ns.threshold == 0.99
