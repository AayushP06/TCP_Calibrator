"""Detector: Conformal prediction engine and incident state tracker.

Classifies incoming windows into BENIGN, REVIEW (uncertain), or ATTACK, and
manages the lifecycle of multi-window security incidents.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

import numpy as np
import pandas as pd
import xgboost as xgb

from tcptracker.features import FEATURE_COLUMNS, extract_window_features
from tcptracker.window import Window


@dataclass
class Incident:
    """Represents a correlated security incident across consecutive windows."""
    incident_id: str
    target_ip: str
    target_port: int
    start_time: float
    last_seen: float
    severity: str  # "ATTACK" or "REVIEW"
    max_confidence: float
    peak_pps: float
    window_count: int = 1
    status: str = "ACTIVE"  # "ACTIVE" or "RESOLVED"

    @property
    def duration(self) -> float:
        return max(self.last_seen - self.start_time, 0.0)


@dataclass
class PredictionResult:
    """Output of detector evaluation for a single Window."""
    window: Window
    probability: float
    prediction_set: Set[str]
    decision: str  # "BENIGN", "REVIEW", or "ATTACK"
    incident: Optional[Incident] = None


class Detector:
    """Inference engine combining XGBoost with Conformal Prediction Sets."""

    def __init__(
        self,
        model_path: Optional[Union[str, Path]] = None,
        alpha: float = 0.05,
        strict_threshold: float = 0.95,
        resolve_timeout: float = 10.0,
        feature_columns: Sequence[str] = FEATURE_COLUMNS,
    ):
        self.alpha = alpha
        self.strict_threshold = strict_threshold
        self.resolve_timeout = resolve_timeout
        self.feature_columns = list(feature_columns)

        self.model = xgb.XGBClassifier()
        self.model_loaded = False
        if model_path is not None:
            path = Path(model_path)
            if path.exists():
                self.model.load_model(str(path))
                self.model_loaded = True

        # Conformal calibration threshold (q_hat)
        # Default q_hat corresponds to 95% confidence
        self.q_hat: float = 1.0 - strict_threshold
        self.calibrated: bool = False

        # Active incident tracking: (target_ip, target_port) -> Incident
        self.active_incidents: Dict[Tuple[str, int], Incident] = {}
        self.closed_incidents: List[Incident] = []

    def calibrate(self, calib_features: pd.DataFrame, calib_labels: np.ndarray) -> float:
        """Calibrate conformal prediction set quantile (q_hat) on held-out data."""
        if not self.model_loaded:
            raise RuntimeError("Model must be loaded or trained before calibration")

        probs = self.model.predict_proba(calib_features[self.feature_columns])
        n_calib = len(calib_labels)
        if n_calib == 0:
            return self.q_hat

        # Non-conformity score = 1 - probability of the true label
        true_class_probs = probs[np.arange(n_calib), calib_labels]
        non_conformity_scores = 1.0 - true_class_probs

        q_level = min(1.0, np.ceil((n_calib + 1) * (1.0 - self.alpha)) / n_calib)
        self.q_hat = float(np.quantile(non_conformity_scores, q_level))
        self.calibrated = True
        return self.q_hat

    def predict_window(self, window: Window) -> PredictionResult:
        """Evaluate a single window and update incident tracking."""
        features_dict = extract_window_features(window, self.feature_columns)
        features_df = pd.DataFrame([features_dict], columns=self.feature_columns)

        if self.model_loaded:
            probs = self.model.predict_proba(features_df)[0]
            prob_benign = float(probs[0])
            prob_attack = float(probs[1])
        else:
            # Fallback heuristic if no model loaded (e.g. syn flood velocity rule)
            if window.flow_packets_per_sec > 100 and window.syn_ratio > 0.8:
                prob_attack = 0.99
                prob_benign = 0.01
            else:
                prob_attack = 0.01
                prob_benign = 0.99

        # Conformal prediction set membership:
        # Include label if (1 - prob) <= q_hat
        pred_set: Set[str] = set()
        if (1.0 - prob_benign) <= self.q_hat:
            pred_set.add("Benign")
        if (1.0 - prob_attack) <= self.q_hat:
            pred_set.add("Attack")

        # Map prediction set to operational decision
        if pred_set == {"Attack"} or prob_attack >= self.strict_threshold:
            decision = "ATTACK"
        elif "Attack" in pred_set and "Benign" in pred_set:
            decision = "REVIEW"
        elif pred_set == {"Benign"}:
            decision = "BENIGN"
        else:
            # Empty prediction set (rare non-conformal anomaly) -> flag for REVIEW
            decision = "REVIEW"
            pred_set.add("Anomalous")

        incident = self._update_incidents(window, decision, prob_attack)
        return PredictionResult(
            window=window,
            probability=prob_attack,
            prediction_set=pred_set,
            decision=decision,
            incident=incident,
        )

    def predict_batch(
        self,
        features_df: pd.DataFrame,
        windows: Optional[List[Window]] = None,
    ) -> List[Tuple[float, Set[str], str]]:
        """Vectorized evaluation of multiple windows for high-throughput batch evaluation."""
        n = len(features_df)
        if n == 0:
            return []

        if self.model_loaded:
            probs = self.model.predict_proba(features_df[self.feature_columns])
            p_benign = probs[:, 0]
            p_attack = probs[:, 1]
        else:
            p_attack = np.zeros(n)
            p_benign = np.ones(n)

        results: List[Tuple[float, Set[str], str]] = []
        for i in range(n):
            pa = float(p_attack[i])
            pb = float(p_benign[i])

            pred_set: Set[str] = set()
            if (1.0 - pb) <= self.q_hat:
                pred_set.add("Benign")
            if (1.0 - pa) <= self.q_hat:
                pred_set.add("Attack")

            if pred_set == {"Attack"} or pa >= self.strict_threshold:
                decision = "ATTACK"
            elif "Attack" in pred_set and "Benign" in pred_set:
                decision = "REVIEW"
            elif pred_set == {"Benign"}:
                decision = "BENIGN"
            else:
                decision = "REVIEW"
                pred_set.add("Anomalous")

            if windows is not None and i < len(windows):
                self._update_incidents(windows[i], decision, pa)

            results.append((pa, pred_set, decision))

        return results

    def _update_incidents(
        self,
        window: Window,
        decision: str,
        probability: float,
    ) -> Optional[Incident]:
        """Update active incidents or create a new one when threats appear."""
        key = (window.target_ip, window.target_port)
        now = window.end_time

        # Check for incident timeouts on inactive targets
        expired_keys = [
            k for k, inc in self.active_incidents.items()
            if (now - inc.last_seen) > self.resolve_timeout
        ]
        for k in expired_keys:
            inc = self.active_incidents.pop(k)
            inc.status = "RESOLVED"
            self.closed_incidents.append(inc)

        active = self.active_incidents.get(key)

        if decision in ("ATTACK", "REVIEW"):
            if active is None:
                # Start new incident
                active = Incident(
                    incident_id=f"inc-{uuid.uuid4().hex[:8]}",
                    target_ip=window.target_ip,
                    target_port=window.target_port,
                    start_time=window.start_time,
                    last_seen=window.end_time,
                    severity=decision,
                    max_confidence=probability,
                    peak_pps=window.flow_packets_per_sec,
                    window_count=1,
                    status="ACTIVE",
                )
                self.active_incidents[key] = active
            else:
                # Update existing incident
                active.last_seen = window.end_time
                active.window_count += 1
                active.max_confidence = max(active.max_confidence, probability)
                active.peak_pps = max(active.peak_pps, window.flow_packets_per_sec)
                if decision == "ATTACK":
                    active.severity = "ATTACK"
            return active
        else:
            # If Benign and active incident has exceeded resolve timeout, close it
            if active and (now - active.last_seen) > self.resolve_timeout:
                self.active_incidents.pop(key)
                active.status = "RESOLVED"
                self.closed_incidents.append(active)
            return active
