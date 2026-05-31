"""
Stratified K-Fold cross-validation utilities.
Enforces that no evaluation occurs on training data.
"""

from __future__ import annotations

import json
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Dict, List, Callable, Optional

from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import (
    accuracy_score, f1_score, roc_auc_score,
    precision_score, recall_score,
)

REPORTS_DIR = Path(__file__).parent.parent.parent / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def stratified_kfold_eval(
    estimator,
    X: np.ndarray,
    y: np.ndarray,
    n_splits: int = 5,
    random_state: int = 42,
    predict_method: str = "predict_proba",
) -> Dict:
    """
    Run stratified K-fold CV on any estimator with a sklearn-compatible API.
    Returns aggregated metrics with mean and std.
    NEVER fits on a fold that includes validation data.
    """
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    fold_metrics: List[Dict] = []

    for fold_idx, (train_idx, val_idx) in enumerate(skf.split(X, y)):
        X_fold_train, X_fold_val = X[train_idx], X[val_idx]
        y_fold_train, y_fold_val = y[train_idx], y[val_idx]

        # Clone-fit for each fold
        try:
            from sklearn.base import clone
            fold_estimator = clone(estimator)
        except Exception:
            # For non-sklearn estimators, re-use and refit
            fold_estimator = estimator

        fold_estimator.fit(X_fold_train, y_fold_train)

        if predict_method == "predict_proba":
            y_prob = fold_estimator.predict_proba(X_fold_val)[:, 1]
            y_pred = (y_prob >= 0.5).astype(int)
        else:
            y_pred = fold_estimator.predict(X_fold_val)
            y_prob = y_pred.astype(float)

        # Train score for gap analysis
        y_train_pred = fold_estimator.predict(X_fold_train)
        train_acc = accuracy_score(y_fold_train, y_train_pred)

        metrics = {
            "fold": fold_idx + 1,
            "train_accuracy": float(train_acc),
            "val_accuracy":   float(accuracy_score(y_fold_val, y_pred)),
            "val_precision":  float(precision_score(y_fold_val, y_pred, zero_division=0)),
            "val_recall":     float(recall_score(y_fold_val, y_pred, zero_division=0)),
            "val_f1":         float(f1_score(y_fold_val, y_pred, zero_division=0)),
            "val_auc":        float(roc_auc_score(y_fold_val, y_prob)),
            "gap":            float(train_acc - accuracy_score(y_fold_val, y_pred)),
        }
        fold_metrics.append(metrics)
        print(f"  Fold {fold_idx+1}: val_acc={metrics['val_accuracy']:.4f}  "
              f"f1={metrics['val_f1']:.4f}  gap={metrics['gap']:.4f}")

    df_folds = pd.DataFrame(fold_metrics)
    summary = {
        "n_splits": n_splits,
        "mean_val_accuracy":  float(df_folds["val_accuracy"].mean()),
        "std_val_accuracy":   float(df_folds["val_accuracy"].std()),
        "mean_val_f1":        float(df_folds["val_f1"].mean()),
        "mean_val_auc":       float(df_folds["val_auc"].mean()),
        "mean_train_accuracy": float(df_folds["train_accuracy"].mean()),
        "mean_gap":           float(df_folds["gap"].mean()),
        "max_gap":            float(df_folds["gap"].max()),
        "overfitting_detected": bool(df_folds["gap"].mean() >= 0.05),
        "fold_details": fold_metrics,
    }

    overfit_flag = "✗ OVERFITTING" if summary["overfitting_detected"] else "✓ OK"
    print(f"\n  Mean val acc : {summary['mean_val_accuracy']:.4f} ± {summary['std_val_accuracy']:.4f}")
    print(f"  Mean val F1  : {summary['mean_val_f1']:.4f}")
    print(f"  Mean gap     : {summary['mean_gap']:.4f}  {overfit_flag}")
    return summary


def cross_validate_all_models(
    rf_model,
    X: np.ndarray,
    y: np.ndarray,
    qsvm_model=None,
    n_splits: int = 5,
) -> Dict:
    """
    Run CV for all models and compare. Prints side-by-side results.
    """
    results = {}

    print(f"\n{'='*60}")
    print(f"Random Forest — {n_splits}-Fold Stratified CV")
    print(f"{'='*60}")
    results["rf"] = stratified_kfold_eval(rf_model.model, X, y, n_splits=n_splits)

    if qsvm_model is not None:
        print(f"\n{'='*60}")
        print(f"QSVM (PCA space, classical SVC proxy) — {n_splits}-Fold CV")
        print(f"{'='*60}")
        # Use classical SVC on PCA-reduced space for CV feasibility
        from sklearn.svm import SVC
        from sklearn.decomposition import PCA
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import MinMaxScaler

        pca_pipe = Pipeline([
            ("pca", PCA(n_components=qsvm_model.n_qubits)),
            ("scale", MinMaxScaler()),
            ("svc", SVC(kernel="rbf", C=qsvm_model.C, probability=True,
                        class_weight="balanced")),
        ])
        results["qsvm_proxy"] = stratified_kfold_eval(pca_pipe, X, y, n_splits=n_splits)

    # Save
    out_path = REPORTS_DIR / "cross_validation_results.json"
    out_path.write_text(json.dumps(results, indent=2))
    print(f"\n[CV] Results saved → {out_path}")
    return results
