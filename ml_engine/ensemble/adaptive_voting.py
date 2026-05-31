"""
Adaptive ensemble voting: combines RF and QSVM scores with dynamic weight adjustment.
Graceful degradation: falls back to RF-only if QSVM is unavailable.
"""

from __future__ import annotations

import json
import joblib
import numpy as np
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional, Dict, Tuple

ARTIFACTS_DIR = Path(__file__).parent.parent.parent / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)


@dataclass
class DetectionResult:
    """Complete detection output for one sample."""
    final_score: float
    severity: str           # "HIGH" | "MEDIUM" | "LOW"
    rf_score: float
    qsvm_score: float
    rf_weight: float
    qsvm_weight: float
    quantum_used: bool
    confidence: float       # How confident we are in the prediction

    def to_dict(self) -> dict:
        return asdict(self)


class AdaptiveEnsemble:
    """
    Weighted ensemble: final_score = w_rf × RF_prob + w_qsvm × QSVM_prob.
    Weights are adjusted dynamically based on per-model confidence (certainty of prediction).
    """

    # Default weights
    DEFAULT_W_RF = 0.60
    DEFAULT_W_QSVM = 0.40

    # Severity thresholds
    HIGH_THRESHOLD = 0.80
    MEDIUM_THRESHOLD = 0.50

    def __init__(
        self,
        rf_model=None,
        qsvm_model=None,
        w_rf: float = DEFAULT_W_RF,
        w_qsvm: float = DEFAULT_W_QSVM,
    ):
        self._rf = rf_model
        self._qsvm = qsvm_model
        self._base_w_rf = w_rf
        self._base_w_qsvm = w_qsvm
        self._qsvm_available = qsvm_model is not None

        if not self._qsvm_available:
            print("[ENSEMBLE] QSVM not loaded — operating in RF-only mode (w_rf=1.0)")

    # ------------------------------------------------------------------
    # Single-sample scoring
    # ------------------------------------------------------------------

    def predict_single(self, X: np.ndarray) -> DetectionResult:
        """Score a single feature vector. X shape: (n_features,)."""
        if X.ndim == 1:
            X = X.reshape(1, -1)

        rf_score = float(self._rf.predict_proba(X)[0, 1]) if self._rf else 0.5
        qsvm_score, qsvm_used = self._get_qsvm_score(X)

        final_score, w_rf, w_qsvm = self._compute_weighted_score(
            rf_score, qsvm_score, qsvm_used
        )
        severity = self._classify_severity(final_score)
        confidence = self._estimate_confidence(rf_score, qsvm_score, qsvm_used)

        return DetectionResult(
            final_score=final_score,
            severity=severity,
            rf_score=rf_score,
            qsvm_score=qsvm_score,
            rf_weight=w_rf,
            qsvm_weight=w_qsvm,
            quantum_used=qsvm_used,
            confidence=confidence,
        )

    # ------------------------------------------------------------------
    # Batch scoring (for evaluation)
    # ------------------------------------------------------------------

    def predict_batch(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """
        Returns (final_scores, rf_scores, qsvm_scores) arrays.
        Efficient for bulk evaluation.
        """
        if self._rf is not None:
            raw = self._rf.predict_proba(X)
            rf_scores = raw[:, 1] if raw.ndim == 2 else raw
        else:
            rf_scores = np.full(len(X), 0.5)

        if self._qsvm_available and self._qsvm is not None:
            try:
                qsvm_scores = self._qsvm.predict_proba(X)
                qsvm_used = True
            except Exception as e:
                print(f"[ENSEMBLE] QSVM batch predict failed ({e}), using RF only")
                qsvm_scores = rf_scores.copy()
                qsvm_used = False
        else:
            qsvm_scores = rf_scores.copy()
            qsvm_used = False

        final_scores = self._batch_weighted(rf_scores, qsvm_scores, qsvm_used)
        return final_scores, rf_scores, qsvm_scores

    def predict_labels(self, X: np.ndarray) -> np.ndarray:
        """Return binary predictions (0/1)."""
        final_scores, _, _ = self.predict_batch(X)
        return (final_scores >= self.MEDIUM_THRESHOLD).astype(int)

    # ------------------------------------------------------------------
    # Weight logic
    # ------------------------------------------------------------------

    def _compute_weighted_score(
        self, rf_score: float, qsvm_score: float, qsvm_used: bool
    ) -> Tuple[float, float, float]:
        if not qsvm_used:
            return rf_score, 1.0, 0.0

        # Dynamic weight: boost model that is more confident (further from 0.5)
        rf_conf = abs(rf_score - 0.5)
        qsvm_conf = abs(qsvm_score - 0.5)
        total_conf = rf_conf + qsvm_conf + 1e-8

        # Blend default weights with confidence-based weights
        conf_w_rf = rf_conf / total_conf
        conf_w_qsvm = qsvm_conf / total_conf

        alpha = 0.5  # blend factor between default and confidence-based
        w_rf = alpha * self._base_w_rf + (1 - alpha) * conf_w_rf
        w_qsvm = alpha * self._base_w_qsvm + (1 - alpha) * conf_w_qsvm

        # Renormalize
        total_w = w_rf + w_qsvm
        w_rf /= total_w
        w_qsvm /= total_w

        final = w_rf * rf_score + w_qsvm * qsvm_score
        return float(np.clip(final, 0.0, 1.0)), float(w_rf), float(w_qsvm)

    def _batch_weighted(
        self, rf_scores: np.ndarray, qsvm_scores: np.ndarray, qsvm_used: bool
    ) -> np.ndarray:
        if not qsvm_used:
            return rf_scores

        rf_conf = np.abs(rf_scores - 0.5)
        qsvm_conf = np.abs(qsvm_scores - 0.5)
        total_conf = rf_conf + qsvm_conf + 1e-8

        conf_w_rf = rf_conf / total_conf
        conf_w_qsvm = qsvm_conf / total_conf

        alpha = 0.5
        w_rf = alpha * self._base_w_rf + (1 - alpha) * conf_w_rf
        w_qsvm = alpha * self._base_w_qsvm + (1 - alpha) * conf_w_qsvm
        total_w = w_rf + w_qsvm
        w_rf /= total_w
        w_qsvm /= total_w

        final = w_rf * rf_scores + w_qsvm * qsvm_scores
        return np.clip(final, 0.0, 1.0)

    # ------------------------------------------------------------------
    # Classification
    # ------------------------------------------------------------------

    def _classify_severity(self, score: float) -> str:
        if score >= self.HIGH_THRESHOLD:
            return "HIGH"
        elif score >= self.MEDIUM_THRESHOLD:
            return "MEDIUM"
        return "LOW"

    def _estimate_confidence(self, rf: float, qsvm: float, qsvm_used: bool) -> float:
        """Confidence = how far from the decision boundary (0.5)."""
        if qsvm_used:
            avg = (rf + qsvm) / 2
        else:
            avg = rf
        return float(min(1.0, abs(avg - 0.5) * 2))

    def _get_qsvm_score(self, X: np.ndarray) -> Tuple[float, bool]:
        if not self._qsvm_available or self._qsvm is None:
            return 0.5, False
        try:
            raw = self._qsvm.predict_proba(X)
            # Handle both 1-D and 2-D outputs
            if hasattr(raw, "__len__") and len(raw) > 0:
                score = float(raw[0]) if len(raw) == 1 else float(raw)
            else:
                score = float(raw)
            return float(np.clip(score, 0.0, 1.0)), True
        except Exception as e:
            print(f"[ENSEMBLE] QSVM inference failed ({e}), using RF-only fallback")
            return 0.5, False

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, path: Optional[Path] = None) -> Path:
        path = path or (ARTIFACTS_DIR / "ensemble.joblib")
        joblib.dump(self, path)
        meta = {
            "base_w_rf": self._base_w_rf,
            "base_w_qsvm": self._base_w_qsvm,
            "high_threshold": self.HIGH_THRESHOLD,
            "medium_threshold": self.MEDIUM_THRESHOLD,
            "qsvm_available": self._qsvm_available,
        }
        path.with_suffix(".json").write_text(json.dumps(meta, indent=2))
        print(f"[ENSEMBLE] Saved → {path}")
        return path

    @staticmethod
    def load(path: Optional[Path] = None) -> "AdaptiveEnsemble":
        path = path or (ARTIFACTS_DIR / "ensemble.joblib")
        return joblib.load(path)
