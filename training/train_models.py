"""
Main training script — runs the full ML pipeline:
1. Load + preprocess UNSW-NB15
2. Train Random Forest with cross-validation
3. Train QSVM with quantum kernel
4. Build ensemble
5. Evaluate all models and generate reports
6. Plot learning curves (anti-overfitting proof)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import numpy as np

sys.path.insert(0, str(Path(__file__).parent.parent))

from training.download_dataset import load_unsw_nb15, load_cicids2017
from pipeline.data_preprocessor import preprocess_dataset
from ml_engine.classical.random_forest import EDRRandomForest
from ml_engine.classical.feature_importance import (
    plot_feature_importance, compute_permutation_importance, generate_importance_report
)
from ml_engine.quantum.qsvm_classifier import QSVMClassifier
from ml_engine.ensemble.adaptive_voting import AdaptiveEnsemble
from ml_engine.evaluation.metrics_reporter import generate_all_reports
from ml_engine.evaluation.learning_curves import run_all_learning_curves
from ml_engine.evaluation.model_comparison import build_comparison_table, plot_model_comparison, check_requirements_met
from ml_engine.evaluation.cross_validator import cross_validate_all_models

REPORTS_DIR = Path(__file__).parent.parent / "reports"
ARTIFACTS_DIR = Path(__file__).parent.parent / "artifacts"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)


def parse_args():
    p = argparse.ArgumentParser(description="Quantum EDR Training Pipeline")
    p.add_argument("--skip-qsvm", action="store_true", help="Skip QSVM (faster testing)")
    p.add_argument("--skip-tuning", action="store_true", help="Skip hyperparameter tuning")
    p.add_argument("--synthetic", action="store_true", help="Use synthetic data")
    p.add_argument("--n-qubits", type=int, default=6, help="Qubits for QSVM PCA")
    p.add_argument("--max-qsvm-samples", type=int, default=1500)
    p.add_argument("--cv-folds", type=int, default=5)
    return p.parse_args()


def main():
    args = parse_args()

    print("\n" + "="*70)
    print("  QUANTUM EDR — TRAINING PIPELINE")
    print("="*70 + "\n")

    # ── Step 1: Load + preprocess ─────────────────────────────────────
    print("\n[STEP 1] Loading UNSW-NB15 dataset …")
    df = load_unsw_nb15(force_synthetic=args.synthetic)

    print(f"\n[STEP 1] Dataset shape: {df.shape}")
    print(f"[STEP 1] Label distribution:\n{df['label'].value_counts()}")

    print("\n[STEP 1] Preprocessing …")
    splits, preprocessor = preprocess_dataset(df, save_artifacts=True)

    X_train = splits["X_train"]
    y_train = splits["y_train"]
    X_val   = splits["X_val"]
    y_val   = splits["y_val"]
    X_test  = splits["X_test"]
    y_test  = splits["y_test"]
    feature_names = splits["feature_names"]

    print(f"\n[STEP 1] Shapes — Train: {X_train.shape}, Val: {X_val.shape}, Test: {X_test.shape}")
    print(f"[STEP 1] Class balance — Train: {y_train.mean():.3f}, Test: {y_test.mean():.3f}")

    # ── Step 2: Random Forest ─────────────────────────────────────────
    print("\n" + "="*60)
    print("[STEP 2] Training Random Forest …")
    print("="*60)

    if not args.skip_tuning:
        from ml_engine.classical.hyperparameter_tuning import tune_random_forest
        tuning = tune_random_forest(X_train, y_train, n_iter=30, cv_folds=args.cv_folds)
        best_rf_params = tuning["best_params"]
        print(f"[STEP 2] Best RF params: {best_rf_params}")
    else:
        best_rf_params = None

    rf = EDRRandomForest(params=best_rf_params)
    cv_results_rf = rf.train(X_train, y_train, feature_names=feature_names, n_cv_folds=args.cv_folds)

    print("\n[STEP 2] Evaluating on VALIDATION set …")
    val_metrics_rf = rf.evaluate(X_val, y_val, split_name="validation")

    print("\n[STEP 2] Evaluating on TEST set (final, never seen before) …")
    test_metrics_rf = rf.evaluate(X_test, y_test, split_name="test")

    # Feature importance
    print("\n[STEP 2] Feature importance …")
    fi = rf.feature_importances()
    plot_feature_importance(fi, title="Random Forest — Feature Importance")
    perm_fi = compute_permutation_importance(rf.model, X_val, y_val, feature_names)
    generate_importance_report(fi, perm_fi)

    rf.save()

    # ── Step 3: QSVM ─────────────────────────────────────────────────
    qsvm = None
    test_metrics_qsvm = {}

    if not args.skip_qsvm:
        print("\n" + "="*60)
        print("[STEP 3] Training QSVM …")
        print("="*60)

        qsvm = QSVMClassifier(
            n_qubits=args.n_qubits,
            feature_map="ZZ",
            reps=2,
            C=1.0,
            max_train_samples=args.max_qsvm_samples,
        )
        cv_results_qsvm = qsvm.train(X_train, y_train, n_cv_folds=3)

        print("\n[STEP 3] Evaluating QSVM on TEST set …")
        test_metrics_qsvm = qsvm.evaluate(X_test, y_test, split_name="test")
        qsvm.save()
    else:
        print("\n[STEP 3] QSVM training skipped (--skip-qsvm)")

    # ── Step 4: Ensemble ─────────────────────────────────────────────
    print("\n" + "="*60)
    print("[STEP 4] Building Adaptive Ensemble …")
    print("="*60)

    ensemble = AdaptiveEnsemble(rf_model=rf, qsvm_model=qsvm)
    ens_scores, _, _ = ensemble.predict_batch(X_test)
    ens_pred = (ens_scores >= 0.5).astype(int)

    from sklearn.metrics import accuracy_score, f1_score, roc_auc_score, precision_score, recall_score
    test_metrics_ens = {
        "accuracy":  float(accuracy_score(y_test, ens_pred)),
        "precision": float(precision_score(y_test, ens_pred, zero_division=0)),
        "recall":    float(recall_score(y_test, ens_pred, zero_division=0)),
        "f1":        float(f1_score(y_test, ens_pred, zero_division=0)),
        "roc_auc":   float(roc_auc_score(y_test, ens_scores)),
    }
    test_metrics_ens["train_val_gap"] = cv_results_rf.get("train_val_gap", 0.0)
    print(f"\n[STEP 4] Ensemble test metrics:")
    for k, v in test_metrics_ens.items():
        if isinstance(v, float):
            print(f"  {k:15s}: {v:.4f}")

    ensemble.save()

    # ── Step 5: Full evaluation suite ───────────────────────────────
    print("\n" + "="*60)
    print("[STEP 5] Generating evaluation reports …")
    print("="*60)

    generate_all_reports(X_test, y_test, rf, qsvm, ensemble)

    # ── Step 6: Learning curves (anti-overfitting proof) ─────────────
    print("\n" + "="*60)
    print("[STEP 6] Computing learning curves …")
    print("="*60)

    from sklearn.svm import SVC
    from sklearn.pipeline import Pipeline
    from sklearn.decomposition import PCA
    from sklearn.preprocessing import MinMaxScaler

    # Use a proxy (PCA + classical SVC) for QSVM learning curve
    qsvm_proxy = Pipeline([
        ("pca", PCA(n_components=args.n_qubits)),
        ("scale", MinMaxScaler()),
        ("svc", SVC(kernel="rbf", C=1.0, probability=True, class_weight="balanced")),
    ])

    run_all_learning_curves(rf, X_train, y_train, qsvm_proxy if not args.skip_qsvm else None)

    # ── Step 7: Model comparison ─────────────────────────────────────
    print("\n" + "="*60)
    print("[STEP 7] Model comparison …")
    print("="*60)

    comparison = {"Random Forest": test_metrics_rf}
    if test_metrics_qsvm:
        comparison["QSVM"] = test_metrics_qsvm
    comparison["Ensemble"] = test_metrics_ens

    df_compare = build_comparison_table(comparison)
    plot_model_comparison(comparison)

    # ── Step 8: Requirements check ───────────────────────────────────
    print("\n" + "="*60)
    print("[STEP 8] Non-functional requirements check …")
    print("="*60)

    reqs = check_requirements_met(test_metrics_ens)
    all_passed = all(reqs.values())
    print(f"\n{'✓ ALL REQUIREMENTS MET' if all_passed else '✗ SOME REQUIREMENTS FAILED'}")

    # Save summary
    summary = {
        "rf": test_metrics_rf,
        "qsvm": test_metrics_qsvm,
        "ensemble": test_metrics_ens,
        "requirements": reqs,
        "all_requirements_met": all_passed,
        "feature_count": len(feature_names),
        "n_train": len(X_train),
        "n_val": len(X_val),
        "n_test": len(X_test),
    }
    (REPORTS_DIR / "training_summary.json").write_text(json.dumps(summary, indent=2))
    print(f"\n[DONE] Reports saved to {REPORTS_DIR}/")
    print(f"[DONE] Models saved to {ARTIFACTS_DIR}/")

    return summary


if __name__ == "__main__":
    main()
