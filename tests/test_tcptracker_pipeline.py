"""Unit tests for tcptracker package and real-data pipeline."""

import time
from pathlib import Path
import numpy as np
import pandas as pd
import pytest

from tcptracker.pcapio import Packet, TH_SYN, TH_ACK, TH_PUSH, read_pcap
from tcptracker.window import Window, WindowEngine
from tcptracker.features import extract_window_features, windows_to_dataframe, FEATURE_COLUMNS
from tcptracker.detector import Detector, Incident, PredictionResult
from tcptracker.realdata import wilson_score_interval, evaluate_windows, EvaluationMetrics
from tcptracker.sim import generate_simulated_benign_flow, generate_simulated_syn_flood, write_test_pcap


def test_packet_properties():
    pkt = Packet(
        ts=100.0,
        src_ip="1.2.3.4",
        dst_ip="5.6.7.8",
        src_port=1234,
        dst_port=80,
        flags=TH_SYN | TH_ACK,
        payload_len=0,
    )
    assert pkt.is_syn
    assert pkt.is_ack
    assert not pkt.is_psh
    assert not pkt.is_rst
    assert not pkt.is_fin


def test_sim_pcap_read_write(tmp_path):
    pcap_file = tmp_path / "test.pcap"
    packets = generate_simulated_benign_flow(start_time=1000.0, duration=2.0)
    assert len(packets) > 0
    write_test_pcap(packets, pcap_file)
    assert pcap_file.exists()

    read_pkts = list(read_pcap(pcap_file))
    assert len(read_pkts) == len(packets)
    assert read_pkts[0].src_ip == packets[0].src_ip
    assert read_pkts[0].dst_ip == packets[0].dst_ip
    assert read_pkts[0].dst_port == 80


def test_window_engine_aggregation():
    engine = WindowEngine(window_duration=1.0)
    pkts = [
        Packet(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1000, dst_port=80, flags=TH_SYN, payload_len=0),
        Packet(ts=1.2, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1000, dst_port=80, flags=TH_ACK, payload_len=100),
        Packet(ts=1.5, src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80, dst_port=1000, flags=TH_ACK, payload_len=200),
        # Packet at 2.1 triggers closure of window starting at 1.0
        Packet(ts=2.1, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1001, dst_port=80, flags=TH_SYN, payload_len=0),
    ]

    closed = []
    for p in pkts:
        closed.extend(engine.add_packet(p))

    # The 1.0-2.0s window for (10.0.0.2, 80) should be closed
    assert len(closed) >= 1
    w = closed[0]
    assert w.target_ip == "10.0.0.2"
    assert w.target_port == 80
    assert w.fwd_packets == 2  # dst was 10.0.0.2:80
    assert w.syn_count == 1
    assert w.ack_count == 1
    assert w.flow_packets_per_sec >= 1.0

    # Flushing remaining
    remaining = engine.flush()
    assert len(remaining) >= 1


def test_features_extraction():
    w = Window(
        target_ip="192.168.1.1",
        target_port=443,
        start_time=10.0,
        end_time=11.0,
        packet_count=50,
        fwd_packets=40,
        bwd_packets=10,
        syn_count=5,
        ack_count=45,
        psh_count=20,
    )

    feat = extract_window_features(w, FEATURE_COLUMNS)
    assert feat["Destination Port"] == 443
    assert feat["Flow Duration"] == 1.0
    assert feat["ACK Flag Count"] == 45
    assert feat["PSH Flag Count"] == 20
    assert feat["Fwd Packets/s"] == 40.0
    assert feat["Bwd Packets/s"] == 10.0
    assert feat["Flow Packets/s"] == 50.0

    df = windows_to_dataframe([w])
    assert list(df.columns) == FEATURE_COLUMNS
    assert len(df) == 1


def test_detector_conformal_and_incident():
    detector = Detector(strict_threshold=0.90)
    w_benign = Window(
        target_ip="192.168.1.1",
        target_port=80,
        start_time=1.0,
        end_time=2.0,
        packet_count=5,
        syn_count=1,
        ack_count=4,
    )
    res_b = detector.predict_window(w_benign)
    assert res_b.decision == "BENIGN"

    w_attack = Window(
        target_ip="192.168.1.1",
        target_port=80,
        start_time=2.0,
        end_time=3.0,
        packet_count=2000,
        fwd_packets=2000,
        syn_count=2000,
        ack_count=0,
    )
    res_a = detector.predict_window(w_attack)
    assert res_a.decision in ("ATTACK", "REVIEW")
    assert res_a.incident is not None
    assert res_a.incident.status == "ACTIVE"
    assert res_a.incident.target_ip == "192.168.1.1"


def test_wilson_score_interval():
    p, low, high = wilson_score_interval(95, 100)
    assert p == 0.95
    assert 0.88 <= low < 0.95
    assert 0.95 < high <= 0.99

    p0, l0, h0 = wilson_score_interval(0, 0)
    assert p0 == 0.0 and l0 == 0.0 and h0 == 0.0
