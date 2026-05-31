"""
Learning curves — train vs validation accuracy as a function of training set size.
This is the definitive proof against overfitting: a well-fitted model converges.
"""

from __future__ import annotations

import json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path
from typing import Optional, List, Dict

from sklearn.model_selection import learning_curve, StratifiedKFold

REPORTS_DIR = Path(__file__).parent.parent.parent / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def compute_learning_curves(
    estimator,
    X: np.ndarray,
    y: np.ndarray,
    model_name: str,
    train_sizes: Optional[List[float]] = None,
    n_cv_folds: int = 5,
    scoring: str = "accuracy",
) -> Dict:
    """
    Compute train and cross-val scores at multiple training sizes.
    Returns dict of train/val means and stds.
    """
    train_sizes = train_sizes or [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    skf = StratifiedKFold(n_splits=n_cv_folds, shuffle=True, random_state=42)

    print(f"\n[LC] Computing learning curves for {model_name} …")
    sizes, train_scores, val_scores = learning_curve(
        estimator, X, y,
        train_sizes=train_sizes,
        cv=skf,
        scoring=scoring,
        n_jobs=-1,
        return_times=False,
    )

    train_mean = train_scores.mean(axis=1)
    train_std = train_scores.std(axis=1)
    val_mean = val_scores.mean(axis=1)
    val_std = val_scores.std(axis=1)

    # Overfitting detection
    final_gap = float(train_mean[-1] - val_mean[-1])
    overfit_flag = final_gap >= 0.05

    result = {
        "model": model_name,
        "train_sizes": sizes.tolist(),
        "train_mean": train_mean.tolist(),
        "train_std": train_std.tolist(),
        "val_mean": val_mean.tolist(),
        "val_std": val_std.tolist(),
        "final_train_score": float(train_mean[-1]),
        "final_val_score": float(val_mean[-1]),
        "final_gap": final_gap,
        "overfitting_detected": overfit_flag,
    }
    print(f"[LC] Final train {scoring}: {train_mean[-1]:.4f}")
    print(f"[LC] Final val   {scoring}: {val_mean[-1]:.4f}")
    print(f"[LC] Gap: {final_gap:.4f}  {'✗ OVERFITTING DETECTED' if overfit_flag else '✓ No overfitting'}")

    return result


def plot_learning_curves(
    lc_results: List[Dict],
    save_path: Optional[Path] = None,
) -> Path:
    """
    Side-by-side learning curve plots for all models.
    Convergence of train/val lines proves no overfitting.
    """
    n_models = len(lc_results)
    fig, axes = plt.subplots(1, n_models, figsize=(6 * n_models, 5), squeeze=False)

    for ax, result in zip(axes[0], lc_results):
        sizes = result["train_sizes"]
        train_mean = np.array(result["train_mean"])
        train_std = np.array(result["train_std"])
        val_mean = np.array(result["val_mean"])
        val_std = np.array(result["val_std"])

        ax.plot(sizes, train_mean, "o-", color="#2196F3", label="Training score")
        ax.fill_between(sizes, train_mean - train_std, train_mean + train_std, alpha=0.15, color="#2196F3")

        ax.plot(sizes, val_mean, "o-", color="#FF5722", label="Cross-val score")
        ax.fill_between(sizes, val_mean - val_std, val_mean + val_std, alpha=0.15, color="#FF5722")

        gap = result["final_gap"]
        overfit_color = "#f44336" if result["overfitting_detected"] else "#4CAF50"
        ax.set_title(
            f"{result['model']}\nGap = {gap:.4f}  "
            f"{'OVERFIT' if result['overfitting_detected'] else 'OK'}",
            color=overfit_color,
        )
        ax.set_xlabel("Training samples")
        ax.set_ylabel("Accuracy")
        ax.set_ylim(0.5, 1.05)
        ax.legend(loc="lower right")
        ax.grid(alpha=0.3)

    plt.suptitle("Learning Curves — Anti-Overfitting Proof", fontsize=13, fontweight="bold")
    plt.tight_layout()

    save_path = save_path or (REPORTS_DIR / "learning_curves.png")
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[LC] Learning curves saved → {save_path}")

    # Save data
    data_path = save_path.with_suffix(".json")
    data_path.write_text(json.dumps(lc_results, indent=2))
    return save_path


def run_all_learning_curves(
    rf_model,
    X_train: np.ndarray,
    y_train: np.ndarray,
    qsvm_proxy=None,
) -> List[Dict]:
    """Compute and plot learning curves for all models."""
    results = []

    rf_lc = compute_learning_curves(rf_model.model, X_train, y_train, model_name="Random Forest")
    results.append(rf_lc)

    if qsvm_proxy is not None:
        qsvm_lc = compute_learning_curves(
            qsvm_proxy, X_train, y_train, model_name="QSVM (PCA proxy)"
        )
        results.append(qsvm_lc)

    plot_learning_curves(results)
    return results
