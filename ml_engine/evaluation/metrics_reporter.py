"""
Metrics reporter: confusion matrix, classification report, ROC curve, PR curve.
All figures are saved to reports/ directory.
"""

from __future__ import annotations

import json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path
from typing import Dict, Optional, List

from sklearn.metrics import (
    confusion_matrix, classification_report,
    roc_curve, auc, precision_recall_curve,
    average_precision_score,
)

REPORTS_DIR = Path(__file__).parent.parent.parent / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def plot_confusion_matrix(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    model_name: str,
    save_path: Optional[Path] = None,
) -> Path:
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    false_positive_rate = fp / (fp + tn + 1e-8)

    fig, ax = plt.subplots(figsize=(5, 4))
    sns.heatmap(
        cm, annot=True, fmt="d", cmap="Blues",
        xticklabels=["Normal", "Attack"],
        yticklabels=["Normal", "Attack"],
        ax=ax,
    )
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(f"{model_name} — Confusion Matrix\nFPR: {false_positive_rate:.3f}")
    plt.tight_layout()

    save_path = save_path or (REPORTS_DIR / f"confusion_matrix_{model_name.lower().replace(' ', '_')}.png")
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[METRICS] Confusion matrix → {save_path}")
    print(f"  TN={tn} FP={fp} FN={fn} TP={tp}  FPR={false_positive_rate:.4f}")
    return save_path


def plot_roc_curve(
    y_true: np.ndarray,
    y_scores_dict: Dict[str, np.ndarray],
    save_path: Optional[Path] = None,
) -> Path:
    """
    Plot ROC curves for multiple models on one figure.
    y_scores_dict: {"Model Name": probabilities_array}
    """
    colors = ["#2196F3", "#FF5722", "#4CAF50", "#9C27B0"]
    fig, ax = plt.subplots(figsize=(6, 5))

    for (name, y_score), color in zip(y_scores_dict.items(), colors):
        fpr, tpr, _ = roc_curve(y_true, y_score)
        roc_auc = auc(fpr, tpr)
        ax.plot(fpr, tpr, color=color, lw=2, label=f"{name} (AUC={roc_auc:.4f})")

    ax.plot([0, 1], [0, 1], "k--", lw=1, label="Random")
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curves — Model Comparison")
    ax.legend(loc="lower right")
    ax.grid(alpha=0.3)
    plt.tight_layout()

    save_path = save_path or (REPORTS_DIR / "roc_curves.png")
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[METRICS] ROC curves → {save_path}")
    return save_path


def plot_precision_recall(
    y_true: np.ndarray,
    y_scores_dict: Dict[str, np.ndarray],
    save_path: Optional[Path] = None,
) -> Path:
    colors = ["#2196F3", "#FF5722", "#4CAF50"]
    fig, ax = plt.subplots(figsize=(6, 5))

    for (name, y_score), color in zip(y_scores_dict.items(), colors):
        prec, rec, _ = precision_recall_curve(y_true, y_score)
        ap = average_precision_score(y_true, y_score)
        ax.plot(rec, prec, color=color, lw=2, label=f"{name} (AP={ap:.4f})")

    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision-Recall Curves")
    ax.legend(loc="upper right")
    ax.grid(alpha=0.3)
    plt.tight_layout()

    save_path = save_path or (REPORTS_DIR / "pr_curves.png")
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    return save_path


def full_classification_report(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    model_name: str,
) -> Dict:
    report_str = classification_report(
        y_true, y_pred,
        target_names=["Normal", "Attack"],
        output_dict=False,
    )
    report_dict = classification_report(
        y_true, y_pred,
        target_names=["Normal", "Attack"],
        output_dict=True,
    )
    print(f"\n[METRICS] {model_name} Classification Report:")
    print(report_str)

    out_path = REPORTS_DIR / f"report_{model_name.lower().replace(' ', '_')}.json"
    out_path.write_text(json.dumps(report_dict, indent=2))
    return report_dict


def generate_all_reports(
    X_test: np.ndarray,
    y_test: np.ndarray,
    rf_model,
    qsvm_model=None,
    ensemble=None,
) -> Dict:
    """Generate the complete evaluation report suite."""
    scores_dict = {}
    all_reports = {}

    # RF
    rf_prob = rf_model.predict_proba(X_test)
    rf_pred = (rf_prob >= 0.5).astype(int)
    scores_dict["Random Forest"] = rf_prob
    plot_confusion_matrix(y_test, rf_pred, "Random Forest")
    all_reports["rf"] = full_classification_report(y_test, rf_pred, "Random Forest")

    # QSVM
    if qsvm_model is not None:
        try:
            qsvm_prob = qsvm_model.predict_proba(X_test)
            qsvm_pred = (qsvm_prob >= 0.5).astype(int)
            scores_dict["QSVM"] = qsvm_prob
            plot_confusion_matrix(y_test, qsvm_pred, "QSVM")
            all_reports["qsvm"] = full_classification_report(y_test, qsvm_pred, "QSVM")
        except Exception as e:
            print(f"[METRICS] QSVM eval skipped: {e}")

    # Ensemble
    if ensemble is not None:
        ens_prob, _, _ = ensemble.predict_batch(X_test)
        ens_pred = (ens_prob >= 0.5).astype(int)
        scores_dict["Ensemble"] = ens_prob
        plot_confusion_matrix(y_test, ens_pred, "Ensemble")
        all_reports["ensemble"] = full_classification_report(y_test, ens_pred, "Ensemble")

    plot_roc_curve(y_test, scores_dict)
    plot_precision_recall(y_test, scores_dict)

    summary_path = REPORTS_DIR / "evaluation_summary.json"
    summary_path.write_text(json.dumps(all_reports, indent=2))
    print(f"\n[METRICS] Full evaluation suite saved to {REPORTS_DIR}/")
    return all_reports
