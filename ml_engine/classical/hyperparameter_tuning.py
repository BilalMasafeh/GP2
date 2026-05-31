"""
Hyperparameter tuning for Random Forest using RandomizedSearchCV with
stratified K-Fold cross-validation. All search is done on training data only.
"""

from __future__ import annotations

import json
import joblib
import numpy as np
from pathlib import Path
from typing import Dict, Optional

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import RandomizedSearchCV, StratifiedKFold

ARTIFACTS_DIR = Path(__file__).parent.parent.parent / "artifacts"


RF_PARAM_GRID = {
    "n_estimators":      [100, 200, 300, 500],
    "max_depth":         [10, 15, 20, 30, None],
    "min_samples_split": [2, 5, 10, 20],
    "min_samples_leaf":  [1, 2, 5, 10],
    "max_features":      ["sqrt", "log2", 0.3, 0.5],
    "class_weight":      ["balanced", "balanced_subsample"],
    "bootstrap":         [True, False],
}


def tune_random_forest(
    X_train: np.ndarray,
    y_train: np.ndarray,
    n_iter: int = 50,
    cv_folds: int = 5,
    n_jobs: int = -1,
    random_state: int = 42,
    scoring: str = "f1",
) -> Dict:
    """
    Randomized search over RF hyperparameters. Returns best params and CV score.
    NEVER touches validation or test data.
    """
    base_rf = RandomForestClassifier(random_state=random_state)
    skf = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=random_state)

    print(f"[TUNE] RandomizedSearchCV: {n_iter} iterations, {cv_folds}-fold CV, scoring={scoring}")
    search = RandomizedSearchCV(
        estimator=base_rf,
        param_distributions=RF_PARAM_GRID,
        n_iter=n_iter,
        scoring=scoring,
        cv=skf,
        refit=True,
        n_jobs=n_jobs,
        verbose=1,
        random_state=random_state,
        return_train_score=True,
    )
    search.fit(X_train, y_train)

    best = search.best_estimator_
    best_params = search.best_params_
    best_score = search.best_score_

    # Check for overfitting in the best result
    best_idx = search.best_index_
    cv_results = search.cv_results_
    train_score = cv_results["mean_train_score"][best_idx]
    val_score = cv_results["mean_test_score"][best_idx]
    gap = train_score - val_score

    print(f"\n[TUNE] Best CV {scoring}: {best_score:.4f}")
    print(f"[TUNE] Best params: {best_params}")
    print(f"[TUNE] CV train score: {train_score:.4f}")
    print(f"[TUNE] CV val   score: {val_score:.4f}")
    print(f"[TUNE] Gap (train-val): {gap:.4f} {'✓' if gap < 0.05 else '✗ OVERFIT'}")

    # Save
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(best, ARTIFACTS_DIR / "rf_tuned.joblib")
    result = {
        "best_params": best_params,
        "best_cv_score": float(best_score),
        "cv_train_score": float(train_score),
        "cv_val_score": float(val_score),
        "gap": float(gap),
        "scoring": scoring,
    }
    (ARTIFACTS_DIR / "rf_tuning_results.json").write_text(json.dumps(result, indent=2))

    return {"best_estimator": best, "best_params": best_params, "results": result}


if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent.parent))
    from training.download_dataset import load_unsw_nb15
    from pipeline.data_preprocessor import preprocess_dataset

    df = load_unsw_nb15()
    splits, _ = preprocess_dataset(df, save_artifacts=False)
    tune_random_forest(splits["X_train"], splits["y_train"], n_iter=20)
