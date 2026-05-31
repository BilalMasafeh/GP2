"""
PCA dimensionality reduction to prepare data for quantum simulation.
Quantum simulation is exponentially slow; reducing to 4-8 dimensions is mandatory.
"""

from __future__ import annotations

import json
import joblib
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path
from typing import Optional, Tuple

from sklearn.decomposition import PCA
from sklearn.preprocessing import MinMaxScaler

ARTIFACTS_DIR = Path(__file__).parent.parent.parent / "artifacts"
REPORTS_DIR = Path(__file__).parent.parent.parent / "reports"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


class QuantumPCAReducer:
    """
    Reduces feature space to quantum-simulatable dimensions (4–8).
    Applies MinMax scaling after PCA so values fit quantum angle encoding.
    """

    def __init__(self, n_components: int = 6, random_state: int = 42):
        assert 2 <= n_components <= 10, "Keep between 2 and 10 for quantum feasibility"
        self.n_components = n_components
        self._pca = PCA(n_components=n_components, random_state=random_state)
        self._scaler = MinMaxScaler(feature_range=(0, np.pi))
        self._is_fitted = False
        self._explained_variance_ratio: np.ndarray = np.array([])

    def fit(self, X_train: np.ndarray) -> "QuantumPCAReducer":
        transformed = self._pca.fit_transform(X_train)
        self._scaler.fit(transformed)
        self._explained_variance_ratio = self._pca.explained_variance_ratio_
        self._is_fitted = True
        total_var = self._explained_variance_ratio.sum()
        print(f"[PCA] {self.n_components} components explain {total_var:.3f} of variance")
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        assert self._is_fitted
        return self._scaler.transform(self._pca.transform(X))

    def fit_transform(self, X_train: np.ndarray) -> np.ndarray:
        self.fit(X_train)
        return self.transform(X_train)

    def plot_explained_variance(self, save_path: Optional[Path] = None) -> Path:
        assert self._is_fitted
        fig, axes = plt.subplots(1, 2, figsize=(12, 4))

        # Individual
        axes[0].bar(range(1, self.n_components + 1), self._explained_variance_ratio, color="#2196F3")
        axes[0].set_xlabel("Principal Component")
        axes[0].set_ylabel("Explained Variance Ratio")
        axes[0].set_title("PCA — Explained Variance per Component")
        axes[0].grid(alpha=0.3)

        # Cumulative
        cumulative = np.cumsum(self._explained_variance_ratio)
        axes[1].plot(range(1, self.n_components + 1), cumulative, "o-", color="#FF5722")
        axes[1].axhline(0.9, linestyle="--", color="gray", alpha=0.7, label="90% threshold")
        axes[1].set_xlabel("Number of Components")
        axes[1].set_ylabel("Cumulative Explained Variance")
        axes[1].set_title("PCA — Cumulative Variance")
        axes[1].legend()
        axes[1].grid(alpha=0.3)

        plt.tight_layout()
        save_path = save_path or (REPORTS_DIR / "pca_explained_variance.png")
        fig.savefig(save_path, dpi=150)
        plt.close(fig)
        return save_path

    def save(self, path: Optional[Path] = None) -> Path:
        path = path or (ARTIFACTS_DIR / "pca_reducer.joblib")
        joblib.dump(self, path)
        meta = {
            "n_components": self.n_components,
            "explained_variance_ratio": self._explained_variance_ratio.tolist(),
            "total_explained": float(self._explained_variance_ratio.sum()),
        }
        path.with_suffix(".json").write_text(json.dumps(meta, indent=2))
        return path

    @staticmethod
    def load(path: Optional[Path] = None) -> "QuantumPCAReducer":
        path = path or (ARTIFACTS_DIR / "pca_reducer.joblib")
        return joblib.load(path)

    def subsample_for_quantum(
        self,
        X: np.ndarray,
        y: np.ndarray,
        max_samples: int = 2000,
        random_state: int = 42,
    ) -> Tuple[np.ndarray, np.ndarray]:
        """
        Return a stratified subsample for QSVM training.
        Full-dataset quantum simulation is impractical; 2000 samples is the sweet spot.
        """
        rng = np.random.default_rng(random_state)
        n = min(max_samples, len(X))
        # Stratified sampling
        classes, counts = np.unique(y, return_counts=True)
        indices = []
        for cls, cnt in zip(classes, counts):
            cls_idx = np.where(y == cls)[0]
            n_cls = max(1, int(n * cnt / len(y)))
            chosen = rng.choice(cls_idx, size=min(n_cls, len(cls_idx)), replace=False)
            indices.extend(chosen.tolist())
        indices = np.array(indices[:n])
        rng.shuffle(indices)
        print(f"[PCA] Quantum subsample: {len(indices)} samples (from {len(X):,})")
        return X[indices], y[indices]
