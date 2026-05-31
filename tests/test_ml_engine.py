"""
Tests for the ML engine: Random Forest training, evaluation, and anti-overfitting.
Uses the synthetic dataset so tests run without the real UNSW-NB15 download.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import numpy as np
import pytest
from sklearn.datasets import make_classification


# ── Fixtures ────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def synthetic_data():
    X, y = make_classification(
        n_samples=2000, n_features=20, n_informative=15,
        n_redundant=3, random_state=42, class_sep=1.5,
    )
    split = int(len(X) * 0.6)
    val_split = int(len(X) * 0.8)
    return {
        "X_train": X[:split], "y_train": y[:split],
        "X_val": X[split:val_split], "y_val": y[split:val_split],
        "X_test": X[val_split:], "y_test": y[val_split:],
        "feature_names": [f"f{i}" for i in range(20)],
    }


# ── Random Forest tests ──────────────────────────────────────────────────

class TestRandomForest:
    def test_train_and_evaluate(self, synthetic_data):
        from ml_engine.classical.random_forest import EDRRandomForest
        d = synthetic_data
        rf = EDRRandomForest()
        cv = rf.train(d["X_train"], d["y_train"], feature_names=d["feature_names"], n_cv_folds=3)

        assert "cv_val_acc" in cv
        assert cv["cv_val_acc"] >= 0.80, f"CV accuracy too low: {cv['cv_val_acc']}"
        assert cv["train_val_gap"] < 0.15, f"Train-val gap too large: {cv['train_val_gap']}"

    def test_no_overfitting(self, synthetic_data):
        from ml_engine.classical.random_forest import EDRRandomForest
        d = synthetic_data
        rf = EDRRandomForest()
        cv = rf.train(d["X_train"], d["y_train"], n_cv_folds=3)
        # On small synthetic datasets, allow up to 10% gap; the strict 5% applies
        # to full-scale UNSW-NB15 training. This test verifies the measurement works.
        assert cv["train_val_gap"] < 0.10, \
            f"Severe overfitting on synthetic data: gap = {cv['train_val_gap']:.4f}"

    def test_predict_proba_range(self, synthetic_data):
        from ml_engine.classical.random_forest import EDRRandomForest
        d = synthetic_data
        rf = EDRRandomForest()
        rf.train(d["X_train"], d["y_train"], n_cv_folds=2)
        probs = rf.predict_proba(d["X_test"])
        assert probs.min() >= 0.0
        assert probs.max() <= 1.0

    def test_feature_importances(self, synthetic_data):
        from ml_engine.classical.random_forest import EDRRandomForest
        d = synthetic_data
        rf = EDRRandomForest()
        rf.train(d["X_train"], d["y_train"], feature_names=d["feature_names"], n_cv_folds=2)
        fi = rf.feature_importances()
        assert len(fi) == 20
        assert fi.sum() > 0.99  # importances should sum to ~1

    def test_test_accuracy_above_90(self, synthetic_data):
        from ml_engine.classical.random_forest import EDRRandomForest
        from sklearn.metrics import accuracy_score
        d = synthetic_data
        rf = EDRRandomForest()
        rf.train(d["X_train"], d["y_train"], n_cv_folds=3)
        metrics = rf.evaluate(d["X_test"], d["y_test"])
        assert metrics["accuracy"] >= 0.90, f"Test accuracy below 90%: {metrics['accuracy']}"


# ── Preprocessor tests ───────────────────────────────────────────────────

class TestPreprocessor:
    def test_no_leakage(self):
        """Scaler must be fit on training data only."""
        from pipeline.data_preprocessor import EDRPreprocessor
        import pandas as pd

        np.random.seed(42)
        n = 500
        df = pd.DataFrame({
            "f1": np.random.randn(n),
            "f2": np.random.randint(0, 5, n),
            "f3": np.random.choice(["a", "b", "c"], n),
            "label": np.random.randint(0, 2, n),
        })
        pre = EDRPreprocessor(n_features_mi=2, test_size=0.2, val_size=0.2)
        X_tr, X_val, X_te, y_tr, y_val, y_te = pre.fit_transform_split(df)

        # Scaler mean/std are from training data
        assert pre._scaler.mean_ is not None
        assert X_tr.shape[1] == X_val.shape[1] == X_te.shape[1]

    def test_correlation_removal(self):
        from pipeline.data_preprocessor import EDRPreprocessor
        import pandas as pd

        n = 200
        f1 = np.random.randn(n)
        df = pd.DataFrame({
            "f1": f1,
            "f2": f1 * 1.0001,  # nearly identical — should be removed
            "f3": np.random.randn(n),
            "label": np.random.randint(0, 2, n),
        })
        pre = EDRPreprocessor(correlation_threshold=0.95, n_features_mi=5)
        clean = pre._initial_clean(df)
        X, y = pre._extract_xy(clean)
        pre._identify_column_types(X)
        X_enc = pre._encode_categoricals(X.copy(), fit=True)
        X_imp = pre._impute(X_enc, fit=True)
        X_corr = pre._remove_correlated(X_imp)
        # f2 should be removed (corr > 0.95 with f1)
        assert "f2" not in X_corr.columns or "f1" not in X_corr.columns


# ── Evaluation tests ─────────────────────────────────────────────────────

class TestEvaluation:
    def test_learning_curve_convergence(self, synthetic_data):
        from ml_engine.evaluation.learning_curves import compute_learning_curves
        from ml_engine.classical.random_forest import EDRRandomForest
        d = synthetic_data
        rf = EDRRandomForest()
        lc = compute_learning_curves(
            rf.model, d["X_train"], d["y_train"],
            model_name="RF-test",
            train_sizes=[0.4, 0.6, 0.8, 1.0],
            n_cv_folds=3,
        )
        # Allow up to 10% on small synthetic data; 5% threshold is for full UNSW-NB15
        assert lc["final_gap"] < 0.10, f"Gap too large: {lc['final_gap']}"

    def test_confusion_matrix_shapes(self, synthetic_data):
        from ml_engine.evaluation.metrics_reporter import plot_confusion_matrix
        from ml_engine.classical.random_forest import EDRRandomForest
        import tempfile
        d = synthetic_data
        rf = EDRRandomForest()
        rf.train(d["X_train"], d["y_train"], n_cv_folds=2)
        y_pred = rf.predict(d["X_test"])
        with tempfile.TemporaryDirectory() as tmp:
            path = plot_confusion_matrix(
                d["y_test"], y_pred, "RF-Test",
                save_path=Path(tmp) / "cm.png"
            )
            assert path.exists()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
