"""
Feature importance analysis for the Random Forest model.
Outputs: bar chart, SHAP-style permutation importance, and JSON report.
"""

from __future__ import annotations

import json
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path
from typing import Optional

from sklearn.inspection import permutation_importance

REPORTS_DIR = Path(__file__).parent.parent.parent / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def plot_feature_importance(
    importances: pd.Series,
    title: str = "Random Forest — Feature Importance",
    top_n: int = 20,
    save_path: Optional[Path] = None,
) -> Path:
    """Bar chart of top-N feature importances."""
    top = importances.head(top_n)
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.barh(top.index[::-1], top.values[::-1], color="#2196F3", edgecolor="white")
    ax.set_xlabel("Importance (Gini impurity reduction)")
    ax.set_title(title)
    ax.grid(axis="x", alpha=0.3)
    plt.tight_layout()

    save_path = save_path or (REPORTS_DIR / "rf_feature_importance.png")
    fig.savefig(save_path, dpi=150)
    plt.close(fig)
    print(f"[FI] Feature importance plot saved → {save_path}")
    return save_path


def compute_permutation_importance(
    model,
    X_val: np.ndarray,
    y_val: np.ndarray,
    feature_names: list,
    n_repeats: int = 10,
    random_state: int = 42,
) -> pd.Series:
    """
    Model-agnostic permutation importance computed on VALIDATION data.
    More reliable than built-in tree importance for correlated features.
    """
    result = permutation_importance(
        model, X_val, y_val,
        n_repeats=n_repeats,
        random_state=random_state,
        scoring="f1",
        n_jobs=-1,
    )
    perm_series = pd.Series(
        result.importances_mean,
        index=feature_names,
    ).sort_values(ascending=False)
    return perm_series


def generate_importance_report(
    rf_importances: pd.Series,
    perm_importances: Optional[pd.Series] = None,
) -> dict:
    """Write JSON report and return dict."""
    report = {
        "rf_gini_importance": rf_importances.head(20).to_dict(),
    }
    if perm_importances is not None:
        report["permutation_importance"] = perm_importances.head(20).to_dict()

    out_path = REPORTS_DIR / "feature_importance_report.json"
    out_path.write_text(json.dumps(report, indent=2))
    print(f"[FI] Importance report saved → {out_path}")
    return report
