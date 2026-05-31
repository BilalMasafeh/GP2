"""Tests for the adaptive ensemble and fallback handler."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import numpy as np
import pytest


def _sigmoid(x):
    return 1 / (1 + np.exp(-x))


class MockRF:
    """Minimal mock RF — row-independent, consistent for any batch size."""
    def predict_proba(self, X):
        # sigmoid of L2-norm centered at 3 (typical for N(0,1) in 10D)
        norms = np.linalg.norm(X, axis=1)
        probs = np.clip(_sigmoid(norms - 3), 0.05, 0.95)
        return np.column_stack([1 - probs, probs])

    def predict(self, X):
        return (self.predict_proba(X)[:, 1] >= 0.5).astype(int)


class MockQSVM:
    """Minimal mock QSVM — row-independent, consistent for any batch size."""
    def predict_proba(self, X):
        norms = np.linalg.norm(X, axis=1)
        return np.clip(_sigmoid(norms - 2.5), 0.05, 0.95)

    def predict(self, X):
        return (self.predict_proba(X) >= 0.5).astype(int)


@pytest.fixture
def ensemble():
    from ml_engine.ensemble.adaptive_voting import AdaptiveEnsemble
    return AdaptiveEnsemble(rf_model=MockRF(), qsvm_model=MockQSVM())


@pytest.fixture
def rf_only_ensemble():
    from ml_engine.ensemble.adaptive_voting import AdaptiveEnsemble
    return AdaptiveEnsemble(rf_model=MockRF(), qsvm_model=None)


class TestAdaptiveEnsemble:
    def test_predict_single_has_all_fields(self, ensemble):
        X = np.random.randn(1, 10)
        result = ensemble.predict_single(X)
        assert hasattr(result, "final_score")
        assert hasattr(result, "severity")
        assert hasattr(result, "rf_score")
        assert hasattr(result, "qsvm_score")
        assert hasattr(result, "quantum_used")
        assert isinstance(result.quantum_used, bool)

    def test_scores_in_range(self, ensemble):
        X = np.random.randn(50, 10)
        scores, rf, qsvm = ensemble.predict_batch(X)
        assert scores.min() >= 0.0
        assert scores.max() <= 1.0
        assert rf.min() >= 0.0
        assert qsvm.min() >= 0.0

    def test_severity_classification(self, ensemble):
        assert ensemble._classify_severity(0.9) == "HIGH"
        assert ensemble._classify_severity(0.65) == "MEDIUM"
        assert ensemble._classify_severity(0.3) == "LOW"

    def test_rf_only_fallback(self, rf_only_ensemble):
        X = np.random.randn(10, 10)
        result = rf_only_ensemble.predict_single(X)
        assert result.quantum_used is False
        assert result.rf_weight == 1.0
        assert result.qsvm_weight == 0.0

    def test_weights_sum_to_one(self, ensemble):
        X = np.random.randn(1, 10)
        result = ensemble.predict_single(X)
        assert abs(result.rf_weight + result.qsvm_weight - 1.0) < 1e-6

    def test_batch_and_single_consistent(self, ensemble):
        """Batch scores and single scores must agree."""
        X = np.random.randn(5, 10)
        batch_scores, _, _ = ensemble.predict_batch(X)
        for i in range(len(X)):
            single = ensemble.predict_single(X[i])
            assert abs(single.final_score - batch_scores[i]) < 0.01

    def test_serializable(self, ensemble, tmp_path):
        path = tmp_path / "ensemble.joblib"
        saved = ensemble.save(path)
        loaded = type(ensemble).load(path)
        assert loaded._base_w_rf == ensemble._base_w_rf


class TestFallbackHandler:
    def test_check_qiskit(self):
        from ml_engine.ensemble.fallback_handler import check_qiskit_available
        available, msg = check_qiskit_available()
        assert isinstance(available, bool)
        assert isinstance(msg, str)

    def test_system_health_report(self):
        from ml_engine.ensemble.fallback_handler import system_health_report
        report = system_health_report()
        assert "sklearn" in report
        assert "quantum_mode" in report


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
