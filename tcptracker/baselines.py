"""Industry baselines for SYN-flood and anomaly detection.

Implements faithful, tunable baselines for:
1. iptables/nftables Hashlimit (Token-bucket rate limiter)
2. Suricata detection_filter / threshold rule (Signature / Volume)
3. Zeek connection-completion heuristic (State tracking / Notice)
4. TCPTracker Conformal ML (Adaptive learning)
"""

from __future__ import annotations

import math
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np

from tcptracker.realdata import wilson_score_interval
from tcptracker.window import Window


@dataclass
class BaselineAlert:
    timestamp: float
    target_ip: str
    target_port: int
    rule_name: str
    alert_type: str
    rate_pps: float
    details: Dict[str, Any]


@dataclass
class BaselineMetrics:
    name: str
    approach_type: str
    total_windows: int
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    precision_ci: Tuple[float, float]
    recall: float
    recall_ci: Tuple[float, float]
    f1_score: float
    incident_detection_rate: float
    latency_sec: float
    false_alerts_per_hour: float
    strengths: str
    weaknesses: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "approach_type": self.approach_type,
            "total_windows": self.total_windows,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "precision_ci": [round(x, 4) for x in self.precision_ci],
            "recall": round(self.recall, 4),
            "recall_ci": [round(x, 4) for x in self.recall_ci],
            "f1_score": round(self.f1_score, 4),
            "incident_detection_rate": round(self.incident_detection_rate, 4),
            "latency_sec": round(self.latency_sec, 2),
            "false_alerts_per_hour": round(self.false_alerts_per_hour, 2),
            "strengths": self.strengths,
            "weaknesses": self.weaknesses,
        }


class HashlimitBaseline:
    """Linux iptables hashlimit token-bucket rate limiter.

    Emulates: iptables -m hashlimit --hashlimit-above 200/sec
                        --hashlimit-burst 50 --hashlimit-mode dstip,dstport
    """

    def __init__(self, rate_pps: float = 200.0, burst: int = 50):
        self.rate_pps = rate_pps
        self.burst = burst
        # (dst_ip, dst_port) -> (tokens, last_update_ts)
        self._buckets: Dict[Tuple[str, int], Tuple[float, float]] = {}

    def predict_window(self, window: Window) -> bool:
        key = (window.target_ip, window.target_port)
        tokens, last_ts = self._buckets.get(key, (float(self.burst), window.start_time))

        # Refill tokens for time elapsed since last check (up to end of current window)
        elapsed = max(0.0, window.end_time - last_ts)
        tokens = min(float(self.burst), tokens + elapsed * self.rate_pps)

        # Consume tokens for packets in this window
        required = float(window.packet_count)
        if required > tokens:
            # Bucket exhausted -> rate exceeded!
            self._buckets[key] = (0.0, window.end_time)
            return True
        else:
            self._buckets[key] = (tokens - required, window.end_time)
            return False


class SuricataThresholdBaseline:
    """Suricata detection_filter / threshold rule engine.

    Emulates rule:
      alert tcp any any -> $HOME_NET any (flags:S; threshold:type both,
            track by_dst, count 200, seconds 1; msg:"SURICATA TCP SYN Flood";)
    """

    def __init__(self, syn_threshold: int = 200, window_seconds: float = 1.0):
        self.syn_threshold = syn_threshold
        self.window_seconds = window_seconds

    def predict_window(self, window: Window) -> bool:
        rate = window.syn_count / max(window.duration, 0.0001)
        target_rate = self.syn_threshold / max(self.window_seconds, 0.0001)
        return rate >= target_rate


class ZeekNoticeBaseline:
    """Zeek connection completion ratio & volume heuristic.

    Emulates Zeek SYN-flood notice:
      Triggers when incoming SYN volume is significant (>= min_syns) AND
      the ACK completion ratio is abnormally low (< max_ack_ratio).
    """

    def __init__(self, min_syns: int = 100, max_ack_ratio: float = 0.20):
        self.min_syns = min_syns
        self.max_ack_ratio = max_ack_ratio

    def predict_window(self, window: Window) -> bool:
        syn_rate = window.syn_count / max(window.duration, 0.0001)
        if syn_rate < self.min_syns:
            return False
        # Normal traffic has ack_ratio ~ 0.8-1.0; floods have near 0
        return window.ack_ratio < self.max_ack_ratio


def evaluate_baseline_approach(
    name: str,
    approach_type: str,
    predict_fn: Optional[Any],
    windows: List[Window],
    labels: np.ndarray,
    total_duration_hours: float = 1.0,
    strengths: str = "",
    weaknesses: str = "",
    batch_alerts: Optional[Sequence[bool]] = None,
) -> BaselineMetrics:
    """Evaluate any baseline or model over a sequence of windows with known labels."""
    tp = fp = tn = fn = 0
    first_attack_start: Optional[float] = None
    first_alert_time: Optional[float] = None

    for i, w in enumerate(windows):
        true_label = int(labels[i])
        is_alert = bool(batch_alerts[i]) if batch_alerts is not None else bool(predict_fn(w))

        if true_label == 1 and first_attack_start is None:
            first_attack_start = w.start_time

        if is_alert:
            if true_label == 1:
                tp += 1
                if first_alert_time is None:
                    first_alert_time = w.start_time
            else:
                fp += 1
        else:
            if true_label == 1:
                fn += 1
            else:
                tn += 1

    p_val, p_low, p_high = wilson_score_interval(tp, tp + fp)
    r_val, r_low, r_high = wilson_score_interval(tp, tp + fn)
    f1 = (2.0 * p_val * r_val) / max(p_val + r_val, 1e-6)

    latency = 0.0
    if first_attack_start is not None and first_alert_time is not None:
        latency = max(0.0, first_alert_time - first_attack_start)

    positives = tp + fn
    incident_det = 1.0 if (positives > 0 and tp > 0) else (0.0 if positives > 0 else 1.0)
    false_alert_rate = fp / max(total_duration_hours, 0.01)

    return BaselineMetrics(
        name=name,
        approach_type=approach_type,
        total_windows=len(windows),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=p_val,
        precision_ci=(p_low, p_high),
        recall=r_val,
        recall_ci=(r_low, r_high),
        f1_score=f1,
        incident_detection_rate=incident_det,
        latency_sec=latency,
        false_alerts_per_hour=false_alert_rate,
        strengths=strengths,
        weaknesses=weaknesses,
    )
