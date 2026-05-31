"""
Fallback handler: checks system state and decides which models to use.
Ensures the system never crashes due to unavailable quantum dependencies.
"""

from __future__ import annotations

import sys
import logging
from pathlib import Path
from typing import Optional, Tuple

log = logging.getLogger(__name__)


def check_qiskit_available() -> Tuple[bool, str]:
    """Returns (available, reason)."""
    try:
        import qiskit
        import qiskit_machine_learning
        return True, f"Qiskit {qiskit.__version__}"
    except ImportError as e:
        return False, str(e)


def check_qiskit_aer_available() -> Tuple[bool, str]:
    try:
        import qiskit_aer
        return True, f"Qiskit-Aer {qiskit_aer.__version__}"
    except ImportError as e:
        return False, str(e)


def load_best_available_ensemble(artifacts_dir: Optional[Path] = None):
    """
    Load the best available ensemble based on what's in artifacts.
    Priority: full ensemble (RF+QSVM) → RF-only → error.
    """
    from ..ensemble.adaptive_voting import AdaptiveEnsemble
    from ..classical.random_forest import EDRRandomForest

    if artifacts_dir is None:
        artifacts_dir = Path(__file__).parent.parent.parent / "artifacts"

    rf_path = artifacts_dir / "rf_model.joblib"
    qsvm_path = artifacts_dir / "qsvm_model.joblib"
    ensemble_path = artifacts_dir / "ensemble.joblib"

    # Try to load pre-built ensemble first
    if ensemble_path.exists():
        try:
            ensemble = AdaptiveEnsemble.load(ensemble_path)
            log.info("Loaded pre-built ensemble from disk")
            return ensemble
        except Exception as e:
            log.warning(f"Failed to load ensemble ({e}), rebuilding from components")

    # Build from components
    rf = None
    if rf_path.exists():
        try:
            rf = EDRRandomForest.load(rf_path)
            log.info("RF model loaded")
        except Exception as e:
            log.error(f"RF load failed: {e}")

    qsvm = None
    qiskit_ok, qiskit_msg = check_qiskit_available()
    if qiskit_ok and qsvm_path.exists():
        try:
            from ..quantum.qsvm_classifier import QSVMClassifier
            qsvm = QSVMClassifier.load(qsvm_path)
            log.info("QSVM model loaded")
        except Exception as e:
            log.warning(f"QSVM load failed ({e}) — using RF-only mode")

    if rf is None:
        raise RuntimeError(
            "No trained models found. Run training/train_models.py first."
        )

    ensemble = AdaptiveEnsemble(rf_model=rf, qsvm_model=qsvm)
    log.info(
        f"Ensemble built: RF={'✓' if rf else '✗'}, "
        f"QSVM={'✓' if qsvm else '✗ (fallback)'}"
    )
    return ensemble


def system_health_report() -> dict:
    """Print a full status of all dependencies."""
    qiskit_ok, qiskit_msg = check_qiskit_available()
    aer_ok, aer_msg = check_qiskit_aer_available()

    try:
        import sklearn
        sklearn_ok = sklearn.__version__
    except ImportError:
        sklearn_ok = None

    try:
        from PyQt6.QtCore import PYQT_VERSION_STR
        qt_ok = PYQT_VERSION_STR
    except (ImportError, AttributeError):
        qt_ok = None

    try:
        from elasticsearch import Elasticsearch
        es_ok = True
    except ImportError:
        es_ok = False

    report = {
        "sklearn": sklearn_ok,
        "qiskit": qiskit_msg if qiskit_ok else f"MISSING: {qiskit_msg}",
        "qiskit_aer": aer_msg if aer_ok else f"MISSING: {aer_msg}",
        "PyQt6": qt_ok or "MISSING",
        "elasticsearch": "OK" if es_ok else "MISSING",
        "quantum_mode": qiskit_ok and aer_ok,
    }
    print("\n[SYSTEM] Dependency Health Report:")
    for k, v in report.items():
        status = "✓" if v and "MISSING" not in str(v) else "✗"
        print(f"  {status} {k:20s}: {v}")
    return report
