"""
Side-by-side model comparison table and bar chart.
Compares RF, QSVM, and Ensemble on the test set.
"""

from __future__ import annotations

import json
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path
from typing import Dict, Optional

REPORTS_DIR = Path(__file__).parent.parent.parent / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def build_comparison_table(metrics_by_model: Dict[str, Dict]) -> pd.DataFrame:
    """
    metrics_by_model: {"RF": {"accuracy": ..., "f1": ...}, "QSVM": ...}
    Returns formatted DataFrame.
    """
    rows = []
    for model_name, metrics in metrics_by_model.items():
        row = {"Model": model_name}
        row.update({k: f"{v:.4f}" if isinstance(v, float) else v
                    for k, v in metrics.items()})
        rows.append(row)
    df = pd.DataFrame(rows).set_index("Model")
    print("\n[COMPARE] Model comparison:")
    print(df.to_string())
    return df


def plot_model_comparison(
    metrics_by_model: Dict[str, Dict],
    save_path: Optional[Path] = None,
) -> Path:
    models = list(metrics_by_model.keys())
    metric_keys = ["accuracy", "precision", "recall", "f1", "roc_auc"]
    metric_labels = ["Accuracy", "Precision", "Recall", "F1", "AUC-ROC"]

    x = np.arange(len(metric_keys))
    width = 0.8 / len(models)
    colors = ["#2196F3", "#FF5722", "#4CAF50", "#9C27B0"]

    fig, ax = plt.subplots(figsize=(10, 5))
    for i, (model, color) in enumerate(zip(models, colors)):
        vals = [metrics_by_model[model].get(k, 0) for k in metric_keys]
        bars = ax.bar(x + i * width - (len(models) - 1) * width / 2,
                      vals, width, label=model, color=color, edgecolor="white")
        for bar, val in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.005,
                    f"{val:.3f}", ha="center", va="bottom", fontsize=7)

    ax.set_xticks(x)
    ax.set_xticklabels(metric_labels)
    ax.set_ylim(0, 1.1)
    ax.set_ylabel("Score")
    ax.set_title("Model Comparison — Test Set Performance")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    plt.tight_layout()

    save_path = save_path or (REPORTS_DIR / "model_comparison.png")
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[COMPARE] Comparison chart → {save_path}")
    return save_path


def check_requirements_met(metrics: Dict) -> Dict[str, bool]:
    """Verify the project non-functional requirements."""
    checks = {
        "accuracy_gte_90pct":    metrics.get("accuracy", 0) >= 0.90,
        "fpr_lte_5pct":          (1 - metrics.get("precision", 1)) <= 0.05,
        "train_test_gap_lt_5pct": metrics.get("train_val_gap", 1) < 0.05,
    }
    print("\n[COMPARE] Requirements check:")
    for req, passed in checks.items():
        print(f"  {'✓' if passed else '✗'} {req}")
    return checks
