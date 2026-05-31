# Quantum EDR — Quantum-Enhanced Endpoint Detection & Response

A graduation project implementing a full EDR pipeline with hybrid classical+quantum ML detection, automated response, and a real-time PyQt6 dashboard.

## Architecture

```
Layer 1: Collection  →  Sysmon XML config (process, network, registry, file events)
Layer 2: Pipeline    →  Logstash → Elasticsearch → Feature Extractor
Layer 3: Detection   →  Random Forest + QSVM (Quantum Kernel) → Adaptive Ensemble
Layer 4: Action      →  Kill / Quarantine / Block / Alert + PyQt6 Dashboard
```

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
# For Post-Quantum Cryptography (optional):
pip install oqs  # requires liboqs compiled from source
```

### 2. Generate training data (synthetic, no download required)
```bash
python training/download_dataset.py --synthetic
```

### 3. Train models
```bash
# Full pipeline with QSVM:
python training/train_models.py

# Skip QSVM (faster, RF-only):
python training/train_models.py --skip-qsvm --skip-tuning

# Use synthetic data:
python training/train_models.py --synthetic --skip-qsvm
```

### 4. Start ELK Stack (Docker)
```bash
docker-compose -f elk/docker-compose.yml up -d
```

### 5. Start API server
```bash
python backend/app.py
```

### 6. Run the dashboard
```bash
python desktop_app/main.py --demo    # Demo mode (no ELK needed)
python desktop_app/main.py           # Live mode (needs ELK + API)
```

### 7. Start the endpoint agent (requires trained models)
```bash
python agent/endpoint_agent.py --dry-run    # Score events, don't take action
python agent/endpoint_agent.py --synthetic  # Generate synthetic events for testing
```

### 8. Run tests
```bash
pytest tests/ -v
```

## Dataset

Primary: **UNSW-NB15** (2015, UNSW Canberra)  
- 49 features, 10 attack categories, ~2.5M flows  
- Download: https://research.unsw.edu.au/projects/unsw-nb15-dataset  
- Place CSVs in `data/unsw-nb15/`

Secondary (optional): **CICIDS2017** — used for cross-validation only.

## Anti-Overfitting Strategy

- 60/20/20 stratified train/val/test split — **test set never touched until final evaluation**
- 5-fold stratified cross-validation on training data
- Learning curves plotted for every model (saved to `reports/`)
- Train-val gap enforced < 5%
- Correlation filter (> 0.95) removes redundant features
- Mutual information feature selection (top 30)

## Detection Thresholds

| Score | Severity | Auto-Actions |
|-------|----------|-------------|
| ≥ 0.80 | HIGH | Kill process + Quarantine file + Block network |
| 0.50–0.79 | MEDIUM | Quarantine file + Alert + Admin approval |
| < 0.50 | LOW | Log only |

## Project Structure

```
quantum-edr/
├── config/          Sysmon XML, Winlogbeat, Elasticsearch, EDR settings
├── elk/             Docker Compose (ES + Logstash + Kibana) + Logstash pipeline
├── backend/         Flask REST API (connects ES → ML → response module)
├── agent/           Endpoint agent, telemetry collector, PQC crypto
├── pipeline/        Feature extractor, data preprocessor, ES connector
├── ml_engine/
│   ├── classical/   Random Forest + hyperparameter tuning + feature importance
│   ├── quantum/     QSVM + quantum kernel + ZZFeatureMap + PCA reducer
│   ├── ensemble/    Adaptive weighted voting + fallback handler
│   └── evaluation/  Cross-validation, learning curves, metrics, comparison
├── response/        Process kill, file quarantine, network isolation, alerts
├── desktop_app/     PyQt6 dashboard, alert detail, admin controls, settings
├── training/        Train script, dataset download, EDA, report generator
├── tests/           pytest test suite
└── docs/            Architecture, setup guide, ELK setup, evaluation results
```

## Non-Functional Requirements

| Requirement | Target |
|-------------|--------|
| Detection cycle (event → response) | < 2 seconds |
| Detection accuracy (combined) | ≥ 90% |
| False positive rate | ≤ 5% |
| Agent CPU usage | < 15% |
| Agent RAM | < 300 MB |
| ES query latency | < 500 ms |
| Dashboard alert render | < 1 second |

## ELK Stack Setup

See `docs/elk_setup.md` for the full Docker-based ELK setup with Logstash pipeline,
Sysmon config, Winlogbeat installation, and Flask API configuration.
