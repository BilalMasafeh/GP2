"""
Random Forest classifier with:
- Stratified K-Fold cross-validation (k=5)
- Regularization to prevent overfitting
- Feature importance analysis
- Train vs validation gap check (must be < 5%)
"""

from __future__ import annotations

import json
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, Optional, Tuple

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_validate
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, classification_report,
)

ARTIFACTS_DIR = Path(__file__).parent.parent.parent / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)


class EDRRandomForest:
    """
    Random Forest wrapper with anti-overfitting guarantees.
    The model is never evaluated on its own training data in production metrics.
    """

    DEFAULT_PARAMS = {
        "n_estimators": 200,
        "max_depth": 20,
        "min_samples_split": 10,
        "min_samples_leaf": 5,
        "max_features": "sqrt",
        "class_weight": "balanced",
        "n_jobs": -1,
        "random_state": 42,
        "oob_score": True,
    }

    def __init__(self, params: Optional[Dict] = None):
        p = {**self.DEFAULT_PARAMS, **(params or {})}
        self.model = RandomForestClassifier(**p)
        self._params = p
        self._cv_results: Dict = {}
        self._feature_names: list = []
        self._is_fitted = False

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def train(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        feature_names: Optional[list] = None,
        n_cv_folds: int = 5,
    ) -> Dict:
        """
        Fit model and compute cross-validation metrics.
        Returns a metrics dict with train_acc, cv_acc, gap, etc.
        """
        self._feature_names = feature_names or [f"f{i}" for i in range(X_train.shape[1])]
        skf = StratifiedKFold(n_splits=n_cv_folds, shuffle=True, random_state=42)

        print(f"[RF] Running {n_cv_folds}-fold stratified cross-validation …")
        cv_out = cross_validate(
            self.model, X_train, y_train,
            cv=skf,
            scoring=["accuracy", "f1", "roc_auc"],
            return_train_score=True,
            n_jobs=-1,
        )

        # Store CV results
        self._cv_results = {
            "cv_train_acc":    float(cv_out["train_accuracy"].mean()),
            "cv_val_acc":      float(cv_out["test_accuracy"].mean()),
            "cv_val_acc_std":  float(cv_out["test_accuracy"].std()),
            "cv_val_f1":       float(cv_out["test_f1"].mean()),
            "cv_val_auc":      float(cv_out["test_roc_auc"].mean()),
        }
        gap = self._cv_results["cv_train_acc"] - self._cv_results["cv_val_acc"]
        self._cv_results["train_val_gap"] = float(gap)

        print(f"[RF] CV train acc : {self._cv_results['cv_train_acc']:.4f}")
        print(f"[RF] CV val   acc : {self._cv_results['cv_val_acc']:.4f} ± {self._cv_results['cv_val_acc_std']:.4f}")
        print(f"[RF] CV val   F1  : {self._cv_results['cv_val_f1']:.4f}")
        print(f"[RF] CV val   AUC : {self._cv_results['cv_val_auc']:.4f}")
        print(f"[RF] Train/val gap: {gap:.4f} {'✓ OK' if gap < 0.05 else '✗ OVERFITTING DETECTED'}")

        # Final fit on full training set
        print("[RF] Fitting on full training set …")
        self.model.fit(X_train, y_train)
        self._is_fitted = True

        if hasattr(self.model, "oob_score_"):
            print(f"[RF] OOB score: {self.model.oob_score_:.4f}")
            self._cv_results["oob_score"] = float(self.model.oob_score_)

        return self._cv_results

    def evaluate(self, X: np.ndarray, y: np.ndarray, split_name: str = "test") -> Dict:
        """Evaluate on a held-out split. Never call on training data."""
        assert self._is_fitted
        y_pred = self.model.predict(X)
        y_prob = self.model.predict_proba(X)[:, 1]

        metrics = {
            "accuracy":  float(accuracy_score(y, y_pred)),
            "precision": float(precision_score(y, y_pred, zero_division=0)),
            "recall":    float(recall_score(y, y_pred, zero_division=0)),
            "f1":        float(f1_score(y, y_pred, zero_division=0)),
            "roc_auc":   float(roc_auc_score(y, y_prob)),
        }
        print(f"\n[RF] {split_name.upper()} metrics:")
        for k, v in metrics.items():
            print(f"  {k:12s}: {v:.4f}")
        print(f"\n{classification_report(y, y_pred, target_names=['Normal', 'Attack'])}")
        return metrics

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------

    def predict(self, X: np.ndarray) -> np.ndarray:
        assert self._is_fitted
        return self.model.predict(X)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        assert self._is_fitted
        return self.model.predict_proba(X)[:, 1]

    def score(self, X: np.ndarray) -> float:
        """Return attack probability for a single sample (1-D array)."""
        assert self._is_fitted
        if X.ndim == 1:
            X = X.reshape(1, -1)
        return float(self.model.predict_proba(X)[0, 1])

    # ------------------------------------------------------------------
    # Feature importance
    # ------------------------------------------------------------------

    def feature_importances(self) -> pd.Series:
        assert self._is_fitted
        return pd.Series(
            self.model.feature_importances_,
            index=self._feature_names,
        ).sort_values(ascending=False)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, path: Optional[Path] = None) -> Path:
        path = path or (ARTIFACTS_DIR / "rf_model.joblib")
        joblib.dump(self, path)
        meta = {**self._cv_results, "feature_names": self._feature_names, "params": self._params}
        path.with_suffix(".json").write_text(json.dumps(meta, indent=2))
        print(f"[RF] Model saved → {path}")
        return path

    @staticmethod
    def load(path: Optional[Path] = None) -> "EDRRandomForest":
        path = path or (ARTIFACTS_DIR / "rf_model.joblib")
        return joblib.load(path)
