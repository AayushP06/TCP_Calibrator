"""Feature extraction for TCPTracker windows.

Ensures identical feature ordering and normalization across training,
validation, and live inference.
"""

from __future__ import annotations

from typing import Any, Dict, List, Sequence
import pandas as pd

from tcptracker.window import Window

LEGACY_FEATURES: List[str] = [
    "Destination Port",
    "Flow Duration",
    "ACK Flag Count",
    "PSH Flag Count",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Flow Packets/s",
]

REAL_FEATURES: List[str] = [
    "Destination Port",
    "Flow Duration",
    "ACK Flag Count",
    "PSH Flag Count",
    "SYN Flag Count",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Flow Packets/s",
    "ack_ratio",
    "syn_ratio",
    "unique_sources",
]

# Default to legacy 7-feature set for backward compatibility with trained model
FEATURE_COLUMNS = LEGACY_FEATURES


def extract_window_features(
    window: Window,
    feature_columns: Sequence[str] = LEGACY_FEATURES,
) -> Dict[str, Any]:
    """Extract a dictionary of feature values from a Window object."""
    feature_map = {
        "Destination Port": window.target_port,
        "Flow Duration": window.duration,
        "ACK Flag Count": window.ack_count,
        "PSH Flag Count": window.psh_count,
        "SYN Flag Count": window.syn_count,
        "Fwd Packets/s": window.fwd_packets_per_sec,
        "Bwd Packets/s": window.bwd_packets_per_sec,
        "Flow Packets/s": window.flow_packets_per_sec,
        "ack_ratio": window.ack_ratio,
        "syn_ratio": window.syn_ratio,
        "unique_sources": window.unique_sources,
        "RST Flag Count": window.rst_count,
        "FIN Flag Count": window.fin_count,
        "Payload Bytes": window.payload_bytes,
    }

    return {col: feature_map.get(col, 0.0) for col in feature_columns}


def windows_to_dataframe(
    windows: Sequence[Window],
    feature_columns: Sequence[str] = LEGACY_FEATURES,
) -> pd.DataFrame:
    """Convert a sequence of Windows into a Pandas DataFrame ready for XGBoost."""
    records = [extract_window_features(w, feature_columns) for w in windows]
    return pd.DataFrame(records, columns=list(feature_columns))
