"""TCPTracker / TCP Calibrator package.

Unified pipeline for real-data packet capture, per-target 1-second time windows,
feature extraction, conformal prediction, and incident detection.
"""

from tcptracker.pcapio import Packet, read_pcap
from tcptracker.window import WindowEngine, Window
from tcptracker.features import extract_window_features, FEATURE_COLUMNS
from tcptracker.detector import Detector, Incident, PredictionResult
from tcptracker.hardening import (
    ReadinessReport,
    Finding,
    Severity,
    assess_deployment,
    format_report,
)

__version__ = "2.0.0"

__all__ = [
    "Packet",
    "read_pcap",
    "WindowEngine",
    "Window",
    "extract_window_features",
    "FEATURE_COLUMNS",
    "Detector",
    "Incident",
    "PredictionResult",
    "ReadinessReport",
    "Finding",
    "Severity",
    "assess_deployment",
    "format_report",
]
