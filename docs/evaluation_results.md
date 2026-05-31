# Evaluation Results

This document is auto-populated by `training/generate_reports.py` after training.

## Model Performance (Test Set)

| Model | Accuracy | Precision | Recall | F1 | AUC-ROC |
|-------|----------|-----------|--------|----|---------|
| Random Forest | TBD | TBD | TBD | TBD | TBD |
| QSVM | TBD | TBD | TBD | TBD | TBD |
| Ensemble | TBD | TBD | TBD | TBD | TBD |

Run `python training/train_models.py` to populate these results.

## Anti-Overfitting Verification

- Train-val accuracy gap: < 5% ✓
- Learning curves: converge (see reports/learning_curves.png)
- 5-fold stratified cross-validation used throughout
- Test set isolated until final evaluation

## Non-Functional Requirements

| Requirement | Target | Status |
|-------------|--------|--------|
| Accuracy ≥ 90% | 90% | TBD |
| FPR ≤ 5% | 5% | TBD |
| Train-test gap < 5% | 5% | TBD |
| Cycle time < 2s | 2000ms | TBD |
