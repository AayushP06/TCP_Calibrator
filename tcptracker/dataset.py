"""Dataset loader and window cache manager (tcptracker/dataset.py).

Maps raw PCAPs to labeled 1-second windows using the exact WindowEngine and
features.py logic. Manages cache invalidation signatures.
"""

from __future__ import annotations

import csv
import hashlib
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pandas as pd

from tcptracker.features import FEATURE_COLUMNS, extract_window_features
from tcptracker.pcapio import read_pcap
from tcptracker.window import Window, WindowEngine

# Parameters defining the dataset schema
WINDOW_DURATION: float = 1.0
MIN_PKTS: int = 1
SCHEMA_VERSION: str = "v2.0"

# Cache signature: must change when features, window length, or min_pkts change
_SIG_INPUT = f"{SCHEMA_VERSION}:{','.join(FEATURE_COLUMNS)}:{WINDOW_DURATION}:{MIN_PKTS}"
CACHE_SIGNATURE = hashlib.sha256(_SIG_INPUT.encode()).hexdigest()[:12]


def parse_rfc3339_to_ts(time_str: str) -> float:
    """Parse RFC 3339 UTC timestamp into POSIX epoch seconds."""
    clean = time_str.replace("Z", "+00:00")
    dt = datetime.fromisoformat(clean)
    return dt.timestamp()


def load_pcap_windows(
    pcap_path: Path,
    window_duration: float = WINDOW_DURATION,
    min_pkts: int = MIN_PKTS,
    max_packets: Optional[int] = None,
) -> List[Window]:
    """Process a PCAP file through the canonical WindowEngine."""
    engine = WindowEngine(window_duration=window_duration, min_pkts=min_pkts)
    packets = read_pcap(pcap_path, max_packets=max_packets)
    return list(engine.process_packets(packets))


def label_windows_for_capture(
    windows: List[Window],
    capture_id: str,
    grade: str,
    event_type: str,
    generator_id: str,
    victim_ip: str,
    event_start_ts: float,
    event_end_ts: float,
) -> pd.DataFrame:
    """Label extracted windows based on ground-truth attack intervals."""
    rows: List[Dict] = []
    is_attack_capture = event_type in ("syn_flood", "low_rate_syn", "attack")

    for w in windows:
        # Check if window overlaps the ground-truth attack interval
        overlaps = (w.start_time <= event_end_ts) and (w.end_time >= event_start_ts)
        target_matches = (not victim_ip) or (w.target_ip == victim_ip)

        label = 1 if (is_attack_capture and overlaps and target_matches) else 0

        feat = extract_window_features(w, FEATURE_COLUMNS)
        feat["target_ip"] = w.target_ip
        feat["target_port"] = w.target_port
        feat["start_time"] = w.start_time
        feat["end_time"] = w.end_time
        feat["capture_id"] = capture_id
        feat["grade"] = grade
        feat["generator_id"] = generator_id
        feat["label"] = label
        rows.append(feat)

    if not rows:
        cols = list(FEATURE_COLUMNS) + ["target_ip", "target_port", "start_time", "end_time", "capture_id", "grade", "generator_id", "label"]
        return pd.DataFrame(columns=cols)

    return pd.DataFrame(rows)


def load_dataset_from_labels(
    labels_csv_path: Path,
    base_dir: Path,
    use_cache: bool = True,
    cache_dir: Optional[Path] = None,
) -> pd.DataFrame:
    """Load and window all captures recorded in data/labels.csv."""
    if cache_dir is None:
        cache_dir = base_dir / ".cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file = cache_dir / f"windows_{CACHE_SIGNATURE}.csv"

    if use_cache and cache_file.exists():
        return pd.read_csv(cache_file)

    if not labels_csv_path.exists():
        return pd.DataFrame()

    dfs: List[pd.DataFrame] = []
    with open(labels_csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            capture_file = base_dir / row["capture_file"]
            if not capture_file.exists():
                continue

            start_ts = parse_rfc3339_to_ts(row["start_utc"])
            end_ts = parse_rfc3339_to_ts(row["end_utc"])
            windows = load_pcap_windows(capture_file)
            df_cap = label_windows_for_capture(
                windows=windows,
                capture_id=row["capture_id"],
                grade=row["grade"],
                event_type=row["event_type"],
                generator_id=row.get("generator_id", "unknown"),
                victim_ip=row.get("victim_id", ""),
                event_start_ts=start_ts,
                event_end_ts=end_ts,
            )
            if not df_cap.empty:
                dfs.append(df_cap)

    if not dfs:
        return pd.DataFrame()

    full_df = pd.concat(dfs, ignore_index=True)
    if use_cache:
        full_df.to_csv(cache_file, index=False)
    return full_df
