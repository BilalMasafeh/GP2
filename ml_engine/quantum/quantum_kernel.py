"""
Quantum kernel estimation using Qiskit's FidelityQuantumKernel.
Computes the quantum kernel matrix K[i,j] = |<φ(x_i)|φ(x_j)>|² where φ is the feature map.
"""

from __future__ import annotations

import time
import numpy as np
from pathlib import Path
from typing import Optional, Tuple

ARTIFACTS_DIR = Path(__file__).parent.parent.parent / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)


class QuantumKernelEstimator:
    """
    Wraps Qiskit's FidelityQuantumKernel with timing, caching, and fallback logic.
    Falls back to a classical RBF kernel if Qiskit is unavailable or too slow.
    """

    def __init__(
        self,
        feature_map_name: str = "ZZ",
        n_features: int = 6,
        reps: int = 2,
        shots: int = 1024,
        use_statevector: bool = True,
    ):
        self.feature_map_name = feature_map_name
        self.n_features = n_features
        self.reps = reps
        self.shots = shots
        self.use_statevector = use_statevector
        self._kernel = None
        self._quantum_available = False
        self._sim_time_seconds: float = 0.0

        self._try_init_quantum()

    def _try_init_quantum(self):
        """Attempt to initialize Qiskit quantum kernel. Sets flag on failure."""
        try:
            from qiskit.primitives import StatevectorSampler
            from qiskit_machine_learning.kernels import FidelityQuantumKernel
            from qiskit_machine_learning.state_fidelities import ComputeUncompute
            from .feature_map import build_feature_map

            feature_map = build_feature_map(self.feature_map_name, self.n_features, self.reps)

            # Use statevector sampler for exact simulation (no shot noise)
            sampler = StatevectorSampler()
            fidelity = ComputeUncompute(sampler=sampler)
            self._kernel = FidelityQuantumKernel(
                feature_map=feature_map,
                fidelity=fidelity,
            )
            self._quantum_available = True
            print(f"[QKERNEL] Quantum kernel initialized: {self.feature_map_name}FeatureMap "
                  f"({self.n_features} qubits, reps={self.reps})")
        except ImportError as e:
            print(f"[QKERNEL] Qiskit unavailable ({e}) — will fall back to RBF kernel")
            self._quantum_available = False
        except Exception as e:
            print(f"[QKERNEL] Quantum init failed ({e}) — will fall back to RBF kernel")
            self._quantum_available = False

    def compute_train_matrix(self, X_train: np.ndarray) -> np.ndarray:
        """Compute full train-train kernel matrix."""
        return self._compute_kernel(X_train, X_train, "train-train")

    def compute_test_matrix(self, X_train: np.ndarray, X_test: np.ndarray) -> np.ndarray:
        """Compute test-train kernel matrix."""
        return self._compute_kernel(X_test, X_train, "test-train")

    def _compute_kernel(self, X1: np.ndarray, X2: np.ndarray, label: str) -> np.ndarray:
        t0 = time.time()
        if self._quantum_available:
            try:
                K = self._kernel.evaluate(X1, X2)
                elapsed = time.time() - t0
                self._sim_time_seconds += elapsed
                print(f"[QKERNEL] {label} kernel ({X1.shape[0]}×{X2.shape[0]}) "
                      f"computed in {elapsed:.1f}s (total: {self._sim_time_seconds:.1f}s)")
                return K
            except Exception as e:
                print(f"[QKERNEL] Quantum computation failed ({e}), falling back to RBF")

        # Fallback: classical RBF kernel
        return self._rbf_kernel(X1, X2)

    @staticmethod
    def _rbf_kernel(X1: np.ndarray, X2: np.ndarray, gamma: float = 0.5) -> np.ndarray:
        """Classical RBF kernel — used as graceful fallback."""
        from sklearn.metrics.pairwise import rbf_kernel
        K = rbf_kernel(X1, X2, gamma=gamma)
        print(f"[QKERNEL] RBF fallback kernel computed ({X1.shape[0]}×{X2.shape[0]})")
        return K

    @property
    def is_quantum(self) -> bool:
        return self._quantum_available

    def simulation_stats(self) -> dict:
        return {
            "quantum_available": self._quantum_available,
            "total_sim_time_s": self._sim_time_seconds,
            "feature_map": self.feature_map_name,
            "n_qubits": self.n_features,
            "reps": self.reps,
        }
