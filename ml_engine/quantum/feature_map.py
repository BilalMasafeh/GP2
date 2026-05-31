"""
Quantum feature maps for encoding classical data into quantum states.
Supports ZZFeatureMap (default) and custom angle-encoding maps.
"""

from __future__ import annotations

import warnings
warnings.filterwarnings('ignore', category=DeprecationWarning)

import numpy as np
from typing import Optional


def get_zz_feature_map(n_features: int, reps: int = 2):
    """
    Build a ZZFeatureMap circuit for `n_features` qubits.
    Returns a Qiskit QuantumCircuit or raises ImportError if Qiskit unavailable.
    """
    from qiskit.circuit.library import zz_feature_map
    fm = zz_feature_map(feature_dimension=n_features, reps=reps, entanglement="linear")
    return fm


def get_pauli_feature_map(n_features: int, reps: int = 2, paulis: Optional[list] = None):
    """PauliFeatureMap — generalization of ZZFeatureMap."""
    from qiskit.circuit.library import PauliFeatureMap
    paulis = paulis or ["Z", "ZZ"]
    fm = PauliFeatureMap(feature_dimension=n_features, reps=reps, paulis=paulis)
    return fm


def get_z_feature_map(n_features: int, reps: int = 1):
    """Simpler ZFeatureMap (first-order, no entanglement) — faster to simulate."""
    from qiskit.circuit.library import z_feature_map
    return z_feature_map(feature_dimension=n_features, reps=reps)


def build_feature_map(name: str, n_features: int, reps: int = 2):
    """Factory. name ∈ {'ZZ', 'Z', 'Pauli'}."""
    name = name.upper()
    if name == "ZZ":
        return get_zz_feature_map(n_features, reps)
    elif name == "Z":
        return get_z_feature_map(n_features, reps)
    elif name == "PAULI":
        return get_pauli_feature_map(n_features, reps)
    else:
        raise ValueError(f"Unknown feature map: {name}. Choose ZZ, Z, or Pauli.")


def circuit_info(circuit) -> dict:
    """Return depth and gate counts for a parameterized circuit."""
    return {
        "depth": circuit.depth(),
        "n_qubits": circuit.num_qubits,
        "n_parameters": len(circuit.parameters),
        "gate_counts": dict(circuit.count_ops()),
    }
