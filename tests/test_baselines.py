"""Unit tests for industry baselines (iptables, Suricata, Zeek)."""

import numpy as np
import pytest

from tcptracker.baselines import (
    HashlimitBaseline,
    SuricataThresholdBaseline,
    ZeekNoticeBaseline,
    evaluate_baseline_approach,
)
from tcptracker.window import Window


def test_hashlimit_baseline_token_bucket():
    hl = HashlimitBaseline(rate_pps=100.0, burst=50)

    # Window with low traffic (10 packets in 1 sec) -> within limit
    w_low = Window(
        target_ip="192.168.1.1",
        target_port=80,
        start_time=0.0,
        end_time=1.0,
        packet_count=10,
    )
    assert not hl.predict_window(w_low)

    # Window with massive burst (500 packets in 1 sec) -> exceeds burst and rate
    w_high = Window(
        target_ip="192.168.1.1",
        target_port=80,
        start_time=1.0,
        end_time=2.0,
        packet_count=500,
    )
    assert hl.predict_window(w_high)


def test_hashlimit_sustained_benign_traffic():
    hl = HashlimitBaseline(rate_pps=200.0, burst=50)
    # 20 consecutive windows of 15 packets each -> must never trigger rate limit
    for i in range(20):
        w = Window(
            target_ip="10.0.0.5",
            target_port=80,
            start_time=float(i),
            end_time=float(i + 1),
            packet_count=15,
        )
        assert not hl.predict_window(w), f"Window {i} triggered false positive on 15 pps traffic"


def test_suricata_threshold_baseline():
    suri = SuricataThresholdBaseline(syn_threshold=200, window_seconds=1.0)

    w_below = Window(
        target_ip="10.0.0.1",
        target_port=80,
        start_time=0.0,
        end_time=1.0,
        syn_count=150,
    )
    assert not suri.predict_window(w_below)

    w_above = Window(
        target_ip="10.0.0.1",
        target_port=80,
        start_time=1.0,
        end_time=2.0,
        syn_count=250,
    )
    assert suri.predict_window(w_above)


def test_zeek_notice_completion_ratio():
    zeek = ZeekNoticeBaseline(min_syns=100, max_ack_ratio=0.20)

    # Flash crowd: high SYNs (200), but legitimate completed handshakes (180 ACKs -> ratio 0.9)
    w_flash_crowd = Window(
        target_ip="10.0.0.1",
        target_port=443,
        start_time=0.0,
        end_time=1.0,
        syn_count=200,
        ack_count=180,
    )
    # Zeek correctly ignores flash crowd
    assert not zeek.predict_window(w_flash_crowd)

    # SYN flood: high SYNs (500), no ACKs (0 ACKs -> ratio 0.0)
    w_flood = Window(
        target_ip="10.0.0.1",
        target_port=80,
        start_time=1.0,
        end_time=2.0,
        syn_count=500,
        ack_count=5,
    )
    assert zeek.predict_window(w_flood)


def test_evaluate_baseline_approach_metrics():
    windows = [
        Window("10.0.0.1", 80, 0.0, 1.0, syn_count=10),
        Window("10.0.0.1", 80, 1.0, 2.0, syn_count=500),
    ]
    labels = np.array([0, 1])

    suri = SuricataThresholdBaseline(syn_threshold=200)
    metrics = evaluate_baseline_approach(
        name="Suricata Test",
        approach_type="Signature",
        predict_fn=suri.predict_window,
        windows=windows,
        labels=labels,
        total_duration_hours=0.05,
    )

    assert metrics.tp == 1
    assert metrics.tn == 1
    assert metrics.fp == 0
    assert metrics.fn == 0
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.incident_detection_rate == 1.0
