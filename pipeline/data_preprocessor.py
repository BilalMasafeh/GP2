"""
Data preprocessing pipeline for the ML engine.
Handles: deduplication, missing values, encoding, normalization,
feature selection (mutual information + correlation filter), and train/val/test splitting.
All steps are fit ONLY on training data to prevent data leakage.
"""

from __future__ import annotations

import json
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from typing import Tuple, List, Dict, Optional

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.feature_selection import mutual_info_classif
from sklearn.impute import SimpleImputer

ARTIFACTS_DIR = Path(__file__).parent.parent / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

# Columns to drop regardless (identifiers, not features)
_DROP_COLS = {"id", "srcip", "dstip", "sport", "dsport", "stime", "ltime",
              "timestamp", "flow_id", "source_ip", "destination_ip"}

# Target column
_LABEL_COL = "label"
_ATTACK_CAT_COL = "attack_cat"


class EDRPreprocessor:
    """
    Fit-transform pipeline that prevents leakage:
    - fit() learns all parameters from TRAINING data only
    - transform() applies learned parameters to any split
    """

    def __init__(
        self,
        correlation_threshold: float = 0.95,
        n_features_mi: int = 30,
        test_size: float = 0.20,
        val_size: float = 0.20,
        random_state: int = 42,
    ):
        self.correlation_threshold = correlation_threshold
        self.n_features_mi = n_features_mi
        self.test_size = test_size
        self.val_size = val_size
        self.random_state = random_state

        self._scaler = StandardScaler()
        self._imputer = SimpleImputer(strategy="median")
        self._label_encoders: Dict[str, LabelEncoder] = {}
        self._selected_features: List[str] = []
        self._categorical_cols: List[str] = []
        self._numeric_cols: List[str] = []
        self._is_fitted = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def fit_transform_split(
        self, df: pd.DataFrame
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray,
               np.ndarray, np.ndarray, np.ndarray]:
        """
        Full pipeline: clean → split → fit on train → transform all splits.
        Returns: X_train, X_val, X_test, y_train, y_val, y_test
        """
        df = self._initial_clean(df)
        X, y = self._extract_xy(df)

        # Stratified 60/20/20 split (train / val / test)
        X_train, X_temp, y_train, y_temp = train_test_split(
            X, y,
            test_size=(self.test_size + self.val_size),
            stratify=y,
            random_state=self.random_state,
        )
        val_fraction = self.val_size / (self.test_size + self.val_size)
        X_val, X_test, y_val, y_test = train_test_split(
            X_temp, y_temp,
            test_size=(1 - val_fraction),
            stratify=y_temp,
            random_state=self.random_state,
        )

        self.fit(X_train, y_train)

        return (
            self.transform(X_train),
            self.transform(X_val),
            self.transform(X_test),
            y_train, y_val, y_test,
        )

    def fit(self, X: pd.DataFrame, y: np.ndarray) -> "EDRPreprocessor":
        """Learn all preprocessing parameters from training data."""
        X = X.copy()
        self._identify_column_types(X)
        X = self._encode_categoricals(X, fit=True)
        X = self._impute(X, fit=True)
        X = self._remove_correlated(X)
        X = self._select_by_mutual_info(X, y)
        self._scaler.fit(X[self._selected_features].values)
        self._is_fitted = True
        return self

    def transform(self, X: pd.DataFrame) -> np.ndarray:
        """Apply learned parameters to a data split."""
        assert self._is_fitted, "Call fit() first."
        X = X.copy()
        X = self._encode_categoricals(X, fit=False)
        X = self._impute(X, fit=False)
        # Align columns — add missing cols as 0 (unseen categories after encoding)
        for col in self._selected_features:
            if col not in X.columns:
                X[col] = 0.0
        return self._scaler.transform(X[self._selected_features].values)

    def save(self, path: Optional[Path] = None) -> Path:
        path = path or (ARTIFACTS_DIR / "preprocessor.joblib")
        joblib.dump(self, path)
        meta = {
            "selected_features": self._selected_features,
            "n_features": len(self._selected_features),
            "categorical_cols": self._categorical_cols,
        }
        path.with_suffix(".json").write_text(json.dumps(meta, indent=2))
        print(f"[INFO] Preprocessor saved → {path}")
        return path

    @staticmethod
    def load(path: Optional[Path] = None) -> "EDRPreprocessor":
        path = path or (ARTIFACTS_DIR / "preprocessor.joblib")
        return joblib.load(path)

    @property
    def feature_names(self) -> List[str]:
        return list(self._selected_features)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _initial_clean(self, df: pd.DataFrame) -> pd.DataFrame:
        df = df.copy()
        # Normalise column names
        df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]

        # Drop identifier / leakage columns
        drop = [c for c in df.columns if c in _DROP_COLS]
        df = df.drop(columns=drop, errors="ignore")

        # Remove exact duplicate rows
        before = len(df)
        df = df.drop_duplicates()
        print(f"[PREPROCESS] Removed {before - len(df):,} duplicate rows")

        # Replace inf with NaN
        df = df.replace([np.inf, -np.inf], np.nan)

        # Drop columns with > 50% missing
        thresh = 0.5 * len(df)
        high_null = [c for c in df.columns if df[c].isnull().sum() > thresh]
        df = df.drop(columns=high_null, errors="ignore")
        if high_null:
            print(f"[PREPROCESS] Dropped high-null columns: {high_null}")

        print(f"[PREPROCESS] After initial clean: {df.shape}")
        return df

    def _extract_xy(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, np.ndarray]:
        drop_target = [_LABEL_COL]
        if _ATTACK_CAT_COL in df.columns:
            drop_target.append(_ATTACK_CAT_COL)
        y = df[_LABEL_COL].values.astype(int)
        X = df.drop(columns=drop_target, errors="ignore")
        return X, y

    def _identify_column_types(self, X: pd.DataFrame):
        self._categorical_cols = X.select_dtypes(include=["object", "category", "string"]).columns.tolist()
        self._numeric_cols = X.select_dtypes(include=[np.number]).columns.tolist()

    def _encode_categoricals(self, X: pd.DataFrame, fit: bool) -> pd.DataFrame:
        for col in self._categorical_cols:
            if col not in X.columns:
                continue
            if fit:
                le = LabelEncoder()
                X[col] = le.fit_transform(X[col].astype(str).fillna("missing"))
                self._label_encoders[col] = le
            else:
                if col in self._label_encoders:
                    le = self._label_encoders[col]
                    known = set(le.classes_)
                    X[col] = X[col].astype(str).fillna("missing")
                    X[col] = X[col].apply(lambda v: v if v in known else le.classes_[0])
                    X[col] = le.transform(X[col])
        return X

    def _impute(self, X: pd.DataFrame, fit: bool) -> pd.DataFrame:
        numeric = [c for c in X.columns if c in self._numeric_cols or c in self._categorical_cols]
        if fit:
            self._imputer.fit(X[numeric])
        if numeric:
            X[numeric] = self._imputer.transform(X[numeric])
        return X

    def _remove_correlated(self, X: pd.DataFrame) -> pd.DataFrame:
        """Drop one of each pair of features with Pearson correlation > threshold."""
        numeric_X = X.select_dtypes(include=[np.number])
        corr_matrix = numeric_X.corr().abs()
        upper = corr_matrix.where(
            np.triu(np.ones(corr_matrix.shape), k=1).astype(bool)
        )
        to_drop = [col for col in upper.columns if (upper[col] > self.correlation_threshold).any()]
        X = X.drop(columns=to_drop, errors="ignore")
        print(f"[PREPROCESS] Removed {len(to_drop)} highly-correlated features")
        return X

    def _select_by_mutual_info(self, X: pd.DataFrame, y: np.ndarray) -> pd.DataFrame:
        """Keep top-N features by mutual information score."""
        numeric_X = X.select_dtypes(include=[np.number]).fillna(0)
        n_keep = min(self.n_features_mi, numeric_X.shape[1])
        mi_scores = mutual_info_classif(
            numeric_X.values, y, random_state=self.random_state
        )
        mi_series = pd.Series(mi_scores, index=numeric_X.columns).sort_values(ascending=False)
        self._selected_features = mi_series.head(n_keep).index.tolist()
        self._mi_scores = mi_series

        print(f"[PREPROCESS] Selected {n_keep} features via mutual information")
        print(f"  Top-10: {self._selected_features[:10]}")
        return X


def preprocess_dataset(df: pd.DataFrame, save_artifacts: bool = True):
    """
    Convenience wrapper: preprocess UNSW-NB15 DataFrame and return all splits.
    """
    pre = EDRPreprocessor(
        correlation_threshold=0.95,
        n_features_mi=30,
        test_size=0.20,
        val_size=0.20,
        random_state=42,
    )

    X, y_raw = pre._extract_xy(pre._initial_clean(df))

    # Stratified 60/20/20 split
    X_tr, X_tmp, y_tr, y_tmp = train_test_split(
        X, y_raw, test_size=0.40, stratify=y_raw, random_state=42
    )
    X_val, X_te, y_val, y_te = train_test_split(
        X_tmp, y_tmp, test_size=0.50, stratify=y_tmp, random_state=42
    )

    pre._identify_column_types(X_tr)
    X_tr_enc = pre._encode_categoricals(X_tr.copy(), fit=True)
    X_tr_imp = pre._impute(X_tr_enc, fit=True)
    X_tr_clean = pre._remove_correlated(X_tr_imp)
    X_tr_sel = pre._select_by_mutual_info(X_tr_clean, y_tr)
    pre._scaler.fit(X_tr_sel[pre._selected_features].values)
    pre._is_fitted = True

    X_train_out = pre._scaler.transform(X_tr_sel[pre._selected_features].values)

    def _apply(X):
        X = pre._encode_categoricals(X.copy(), fit=False)
        X = pre._impute(X, fit=False)
        for c in pre._selected_features:
            if c not in X.columns:
                X[c] = 0.0
        return pre._scaler.transform(X[pre._selected_features].values)

    X_val_out = _apply(X_val)
    X_test_out = _apply(X_te)

    splits = {
        "X_train": X_train_out, "y_train": y_tr,
        "X_val": X_val_out,   "y_val": y_val,
        "X_test": X_test_out, "y_test": y_te,
        "feature_names": pre._selected_features,
    }

    print(f"\n[PREPROCESS] Split sizes:")
    print(f"  Train : {X_train_out.shape}  Positive rate: {y_tr.mean():.3f}")
    print(f"  Val   : {X_val_out.shape}   Positive rate: {y_val.mean():.3f}")
    print(f"  Test  : {X_test_out.shape}  Positive rate: {y_te.mean():.3f}")

    if save_artifacts:
        pre.save()
        np.save(ARTIFACTS_DIR / "X_train.npy", X_train_out)
        np.save(ARTIFACTS_DIR / "y_train.npy", y_tr)
        np.save(ARTIFACTS_DIR / "X_val.npy", X_val_out)
        np.save(ARTIFACTS_DIR / "y_val.npy", y_val)
        np.save(ARTIFACTS_DIR / "X_test.npy", X_test_out)
        np.save(ARTIFACTS_DIR / "y_test.npy", y_te)
        print(f"[PREPROCESS] Artifacts saved to {ARTIFACTS_DIR}/")

    return splits, pre


if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from training.download_dataset import load_unsw_nb15

    df = load_unsw_nb15()
    splits, preprocessor = preprocess_dataset(df)
    print("\nDone. Feature count:", len(splits["feature_names"]))
