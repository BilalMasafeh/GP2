# Quantum EDR — ML Pipeline Notebooks

Academic committee documentation for the Quantum-Enhanced EDR ML pipeline.
All notebooks use the UNSW-NB15 dataset (real or synthetic fallback).

---

## Notebooks Overview

| # | Notebook | Purpose | Key Output |
|---|----------|---------|------------|
| 1 | `01_Data_Loading_and_EDA.ipynb` | Exploratory Data Analysis | Class distribution, correlation matrix, outlier analysis |
| 2 | `02_Data_Preprocessing.ipynb` | Full preprocessing pipeline | `artifacts/X_train.npy`, preprocessor, scaler |
| 3 | `03_Classical_ML_Random_Forest.ipynb` | RF training + anti-overfitting proof | `artifacts/rf_model.joblib`, learning curves |
| 4 | `04_Quantum_ML_QSVM.ipynb` | QSVM with quantum kernel | `artifacts/qsvm_model.joblib`, quantum circuit |
| 5 | `05_Ensemble_and_Final_Evaluation.ipynb` | Ensemble + NFR compliance | Final metrics, compliance report |

---

## Running Order

Notebooks must be run **in order** (1 → 2 → 3 → 4 → 5).
Notebooks 3–5 load preprocessed data from `artifacts/` saved by Notebook 2.

```bash
cd /home/bilal/quantum-edr
source .venv/bin/activate
jupyter notebook notebooks/
```

Or run headlessly:
```bash
jupyter nbconvert --to notebook --execute notebooks/01_Data_Loading_and_EDA.ipynb
```

---

## Data

Each notebook auto-loads the dataset using:
```python
from training.download_dataset import load_unsw_nb15
df = load_unsw_nb15()   # real data if cached, else 50k synthetic samples
```

To force synthetic data:
```python
df = load_unsw_nb15(force_synthetic=True)
```

---

## Anti-Overfitting Evidence (required by committee)

Every model notebook includes:
1. **Learning curves** — visual proof that train/val lines converge
2. **Train-val gap** — asserted < 5% (printed with ✅/❌)
3. **5-fold cross-validation** — stable scores across folds
4. **NFR compliance table** — accuracy ≥ 90%, FP rate ≤ 5%

---

## Artifacts Produced

After running all notebooks, `artifacts/` contains:

```
artifacts/
├── preprocessor.joblib   # Fitted EDRPreprocessor
├── X_train.npy / y_train.npy
├── X_val.npy   / y_val.npy
├── X_test.npy  / y_test.npy
├── rf_model.joblib       # Trained Random Forest
├── qsvm_model.joblib     # Trained QSVM
└── qsvm_pca.joblib       # PCA transformer for QSVM
```
