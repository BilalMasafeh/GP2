# Quantum EDR — Setup Guide

## Prerequisites

- Python 3.10+
- 8 GB RAM minimum (16 GB recommended for QSVM training)
- Windows 10/11 (for Sysmon) or Linux (for testing with synthetic events)

## Installation

```bash
git clone <repo>
cd quantum-edr
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Training (first run)

```bash
# Fast setup with synthetic data (no internet required):
python training/train_models.py --synthetic --skip-qsvm --skip-tuning

# Full training with real data:
python training/download_dataset.py  # or --synthetic
python training/train_models.py --cv-folds 5 --n-qubits 6
```

Training artifacts saved to `artifacts/`:
- `rf_model.joblib` — trained Random Forest
- `qsvm_model.joblib` — trained QSVM
- `ensemble.joblib` — adaptive ensemble
- `preprocessor.joblib` — fitted preprocessor
- `X_test.npy`, `y_test.npy` — held-out test splits

Evaluation reports saved to `reports/`:
- `learning_curves.png` — overfitting proof
- `confusion_matrix_*.png` — per-model confusion matrices
- `roc_curves.png` — ROC comparison
- `model_comparison.png` — bar chart comparison
- `training_summary.json` — all metrics

## Running the Dashboard

```bash
python desktop_app/main.py
```

Requires PyQt6. Connect to Elasticsearch for live data, or run without it for the demo view.

## Running Tests

```bash
pip install pytest
pytest tests/ -v --tb=short
```
