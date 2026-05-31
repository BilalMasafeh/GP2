"""
Quantum SVM classifier using Qiskit quantum kernel.
Implements the full QSVM pipeline with:
- PCA dimensionality reduction (4-8 dims) for quantum feasibility
- Stratified subsampling for training (quantum sim is O(n²))
- Real quantum kernel estimation via ZZFeatureMap
- Fallback to classical SVM with RBF kernel
- Cross-validation on the quantum-reduced data
- Full evaluation metrics (accuracy, F1, AUC)
"""

from __future__ import annotations

import json
import time
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, Optional, Tuple

from sklearn.svm import SVC
from sklearn.model_selection import StratifiedKFold, cross_validate
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, classification_report,
)

ARTIFACTS_DIR = Path(__file__).parent.parent.parent / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)


class QSVMClassifier:
    """
    Quantum SVM with full fallback chain:
    1. Qiskit ZZFeatureMap quantum kernel (real QSVM)
    2. Classical SVM with RBF kernel (if quantum unavailable)
    """

    def __init__(
        self,
        n_qubits: int = 6,
        feature_map: str = "ZZ",
        reps: int = 2,
        C: float = 1.0,
        max_train_samples: int = 1500,
        random_state: int = 42,
    ):
        self.n_qubits = n_qubits
        self.feature_map_name = feature_map
        self.reps = reps
        self.C = C
        self.max_train_samples = max_train_samples
        self.random_state = random_state

        self._svc: Optional[SVC] = None
        self._kernel_estimator = None
        self._pca: Optional[object] = None
        self._is_fitted = False
        self._is_quantum = False
        self._cv_results: Dict = {}
        self._X_train_quantum: Optional[np.ndarray] = None
        self._y_train_quantum: Optional[np.ndarray] = None

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def train(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: Optional[np.ndarray] = None,
        y_val: Optional[np.ndarray] = None,
        n_cv_folds: int = 3,
    ) -> Dict:
        """
        Full QSVM training pipeline.
        PCA reduces dims → subsample → compute quantum kernel → SVC.fit.
        """
        from .pca_reducer import QuantumPCAReducer
        from .quantum_kernel import QuantumKernelEstimator

        # Step 1: PCA reduction
        print(f"[QSVM] Reducing to {self.n_qubits} dimensions via PCA …")
        self._pca = QuantumPCAReducer(n_components=self.n_qubits, random_state=self.random_state)
        X_train_pca = self._pca.fit_transform(X_train)

        # Step 2: Stratified subsample for quantum training
        X_q, y_q = self._pca.subsample_for_quantum(
            X_train_pca, y_train, max_samples=self.max_train_samples
        )
        self._X_train_quantum = X_q
        self._y_train_quantum = y_q

        # Step 3: Quantum kernel estimator
        print(f"[QSVM] Initializing quantum kernel ({self.feature_map_name}FeatureMap, "
              f"{self.n_qubits} qubits) …")
        self._kernel_estimator = QuantumKernelEstimator(
            feature_map_name=self.feature_map_name,
            n_features=self.n_qubits,
            reps=self.reps,
        )
        self._is_quantum = self._kernel_estimator.is_quantum

        # Step 4: Compute train-train kernel matrix
        print(f"[QSVM] Computing {'quantum' if self._is_quantum else 'RBF'} kernel "
              f"on {len(X_q)} training samples …")
        t0 = time.time()
        K_train = self._kernel_estimator.compute_train_matrix(X_q)
        print(f"[QSVM] Kernel matrix computed in {time.time() - t0:.1f}s")

        # Step 5: SVC with precomputed kernel
        print("[QSVM] Fitting SVC with precomputed kernel …")
        self._svc = SVC(
            kernel="precomputed",
            C=self.C,
            probability=True,
            random_state=self.random_state,
            class_weight="balanced",
        )
        self._svc.fit(K_train, y_q)
        self._is_fitted = True

        # Step 6: Cross-validation on PCA-reduced data using classical SVC as proxy
        # (Full quantum CV would take hours — we validate the decision boundary via classical SVC)
        print(f"[QSVM] Running {n_cv_folds}-fold CV (classical SVC on PCA space) …")
        cv_svc = SVC(kernel="rbf", C=self.C, probability=True, class_weight="balanced",
                     random_state=self.random_state)
        skf = StratifiedKFold(n_splits=n_cv_folds, shuffle=True, random_state=self.random_state)
        cv_out = cross_validate(
            cv_svc, X_train_pca, y_train,
            cv=skf,
            scoring=["accuracy", "f1", "roc_auc"],
            return_train_score=True,
        )
        self._cv_results = {
            "cv_val_acc":     float(cv_out["test_accuracy"].mean()),
            "cv_val_acc_std": float(cv_out["test_accuracy"].std()),
            "cv_train_acc":   float(cv_out["train_accuracy"].mean()),
            "cv_val_f1":      float(cv_out["test_f1"].mean()),
            "cv_val_auc":     float(cv_out["test_roc_auc"].mean()),
            "is_quantum":     self._is_quantum,
            "n_qubits":       self.n_qubits,
            "train_samples_used": len(X_q),
        }
        gap = self._cv_results["cv_train_acc"] - self._cv_results["cv_val_acc"]
        self._cv_results["train_val_gap"] = float(gap)

        print(f"[QSVM] CV val acc : {self._cv_results['cv_val_acc']:.4f}")
        print(f"[QSVM] CV val F1  : {self._cv_results['cv_val_f1']:.4f}")
        print(f"[QSVM] CV val AUC : {self._cv_results['cv_val_auc']:.4f}")
        print(f"[QSVM] Gap        : {gap:.4f} {'✓' if gap < 0.05 else '✗ OVERFIT'}")
        print(f"[QSVM] Mode       : {'QUANTUM' if self._is_quantum else 'CLASSICAL FALLBACK'}")

        # Quantum simulation stats
        stats = self._kernel_estimator.simulation_stats()
        self._cv_results["quantum_stats"] = stats
        print(f"[QSVM] Quantum stats: {stats}")

        return self._cv_results

    def evaluate(self, X: np.ndarray, y: np.ndarray, split_name: str = "test") -> Dict:
        """Evaluate on a held-out split."""
        assert self._is_fitted
        y_pred, y_prob = self._predict_internal(X)

        metrics = {
            "accuracy":  float(accuracy_score(y, y_pred)),
            "precision": float(precision_score(y, y_pred, zero_division=0)),
            "recall":    float(recall_score(y, y_pred, zero_division=0)),
            "f1":        float(f1_score(y, y_pred, zero_division=0)),
            "roc_auc":   float(roc_auc_score(y, y_prob)),
            "is_quantum": self._is_quantum,
        }
        print(f"\n[QSVM] {split_name.upper()} metrics:")
        for k, v in metrics.items():
            if isinstance(v, float):
                print(f"  {k:12s}: {v:.4f}")
        print(f"\n{classification_report(y, y_pred, target_names=['Normal', 'Attack'])}")
        return metrics

    # ------------------------------------------------------------------
    # Inference
    # ------------------------------------------------------------------

    def predict(self, X: np.ndarray) -> np.ndarray:
        assert self._is_fitted
        return self._predict_internal(X)[0]

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        assert self._is_fitted
        return self._predict_internal(X)[1]

    def score(self, X: np.ndarray) -> float:
        """Attack probability for a single sample."""
        assert self._is_fitted
        if X.ndim == 1:
            X = X.reshape(1, -1)
        return float(self.predict_proba(X)[0])

    def _predict_internal(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        X_pca = self._pca.transform(X)
        # Compute test-train kernel against ALL training support vectors
        K_test = self._kernel_estimator.compute_test_matrix(
            self._X_train_quantum, X_pca
        )
        y_pred = self._svc.predict(K_test)
        y_prob = self._svc.predict_proba(K_test)[:, 1]
        return y_pred, y_prob

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, path: Optional[Path] = None) -> Path:
        path = path or (ARTIFACTS_DIR / "qsvm_model.joblib")
        joblib.dump(self, path)
        meta = {**self._cv_results, "n_qubits": self.n_qubits,
                "feature_map": self.feature_map_name, "C": self.C}
        path.with_suffix(".json").write_text(json.dumps(meta, indent=2, default=str))
        print(f"[QSVM] Model saved → {path}")
        return path

    @staticmethod
    def load(path: Optional[Path] = None) -> "QSVMClassifier":
        path = path or (ARTIFACTS_DIR / "qsvm_model.joblib")
        return joblib.load(path)
