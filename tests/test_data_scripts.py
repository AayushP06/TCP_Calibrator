import ipaddress
import subprocess
import sys
from pathlib import Path
import pytest

from scripts import fetch_data
from scripts import capture_grade_b

def test_fetch_data_trusted_hosts():
    assert fetch_data.trusted_host("unb.ca")
    assert fetch_data.trusted_host("sub.unb.ca")
    assert fetch_data.trusted_host("fukuda-lab.org")
    assert not fetch_data.trusted_host("malicious-site.com")
    assert not fetch_data.trusted_host("notunb.ca")

def test_fetch_data_validation_rejects_insecure_url():
    args = fetch_data.parse_args([
        "--url", "http://unb.ca/test.pcap",
        "--sha256", "a" * 64,
        "--expected-bytes", "100",
        "--output-name", "test.pcap"
    ])
    with pytest.raises(ValueError, match="Only direct HTTPS URLs are accepted"):
        fetch_data._validate(args)

def test_fetch_data_validation_rejects_untrusted_host():
    args = fetch_data.parse_args([
        "--url", "https://evil.com/test.pcap",
        "--sha256", "a" * 64,
        "--expected-bytes", "100",
        "--output-name", "test.pcap"
    ])
    with pytest.raises(ValueError, match="URL host is not an approved dataset provider"):
        fetch_data._validate(args)

def test_fetch_data_validation_rejects_large_without_approval():
    args = fetch_data.parse_args([
        "--url", "https://unb.ca/test.pcap",
        "--sha256", "a" * 64,
        "--expected-bytes", str(1024**3 + 1),
        "--output-name", "test.pcap"
    ])
    with pytest.raises(ValueError, match="exceeds 1 GiB. Obtain owner approval"):
        fetch_data._validate(args)

def test_fetch_data_validation_rejects_path_traversal():
    args = fetch_data.parse_args([
        "--url", "https://unb.ca/test.pcap",
        "--sha256", "a" * 64,
        "--expected-bytes", "500",
        "--output-name", "../test.pcap"
    ])
    with pytest.raises(ValueError, match="must be a filename, not a path"):
        fetch_data._validate(args)

def test_capture_grade_b_target_validation():
    # Loopback and RFC1918 are allowed
    assert capture_grade_b.parse_target("127.0.0.1") == ipaddress.IPv4Address("127.0.0.1")
    assert capture_grade_b.parse_target("192.168.1.1") == ipaddress.IPv4Address("192.168.1.1")
    assert capture_grade_b.parse_target("10.0.0.5") == ipaddress.IPv4Address("10.0.0.5")
    assert capture_grade_b.parse_target("172.16.0.10") == ipaddress.IPv4Address("172.16.0.10")

    # Public IP must be rejected
    with pytest.raises(Exception):
        capture_grade_b.parse_target("8.8.8.8")

def test_capture_grade_b_validate_loopback_constraints():
    parser = capture_grade_b.build_parser()
    args = parser.parse_args([
        "--target", "127.0.0.1",
        "--iface", "lo",
        "--capture-point", "victim_host", # Incorrect for loopback
        "--target-id", "test-target",
        "--event", "syn_flood",
        "--generator", "scapy",
        "--rate-pps", "200"
    ])
    with pytest.raises(ValueError, match="loopback captures require --grade simulated and --capture-point loopback_fixture"):
        capture_grade_b.validate(args)

def test_capture_grade_b_validate_rate_constraints():
    parser = capture_grade_b.build_parser()
    # syn_flood requires >= 200 pps
    args = parser.parse_args([
        "--target", "127.0.0.1",
        "--iface", "lo",
        "--capture-point", "loopback_fixture",
        "--target-id", "test-target",
        "--grade", "simulated",
        "--event", "syn_flood",
        "--generator", "scapy",
        "--rate-pps", "100"
    ])
    with pytest.raises(ValueError, match="syn_flood runs must use at least 200 packets/s"):
        capture_grade_b.validate(args)

    # low_rate_syn requires <= 50 pps
    args_low = parser.parse_args([
        "--target", "127.0.0.1",
        "--iface", "lo",
        "--capture-point", "loopback_fixture",
        "--target-id", "test-target",
        "--grade", "simulated",
        "--event", "low_rate_syn",
        "--generator", "scapy",
        "--rate-pps", "100"
    ])
    with pytest.raises(ValueError, match="low_rate_syn is limited to 50 packets/s"):
        capture_grade_b.validate(args_low)

def test_capture_grade_b_append_label(tmp_path, monkeypatch):
    test_labels = tmp_path / "labels.csv"
    monkeypatch.setattr(capture_grade_b, "LABELS_PATH", test_labels)
    monkeypatch.setattr(capture_grade_b, "DATA_DIR", tmp_path)

    row = {
        "capture_id": "test-cap-1",
        "grade": "simulated",
        "capture_file": "data/test.pcap",
        "capture_point": "loopback_fixture",
        "target_id": "target-1",
        "event_type": "syn_flood",
        "label_source": "generator_log",
        "start_utc": "2026-11-18T12:00:00Z",
        "end_utc": "2026-11-18T12:00:10Z",
        "capture_started_utc": "2026-11-18T11:59:59Z", # extra field should be ignored gracefully
        "capture_stopped_utc": "2026-11-18T12:00:11Z",
        "generator": "scapy",
        "generator_id": "scapy",
        "rate_pps": "200",
        "victim_id": "target-1",
        "notes": "unit test"
    }
    capture_grade_b.append_label(row)
    assert test_labels.exists()
    content = test_labels.read_text(encoding="utf-8")
    assert "test-cap-1" in content
    assert "capture_id,grade,capture_file" in content
