# Quantum EDR — User Manual

## Table of Contents
1. [System Overview](#1-system-overview)
2. [Installation](#2-installation)
3. [First Run](#3-first-run)
4. [Desktop Application](#4-desktop-application)
5. [Demo Mode](#5-demo-mode)
6. [Response Actions](#6-response-actions)
7. [ML Model Management](#7-ml-model-management)
8. [Admin Controls](#8-admin-controls)
9. [Settings Reference](#9-settings-reference)
10. [Troubleshooting](#10-troubleshooting)

---

## 1. System Overview

Quantum EDR is a four-layer endpoint detection and response system:

| Layer | Component | Technology |
|-------|-----------|------------|
| Collection | Sysmon + Winlogbeat | Windows Event Tracing |
| Pipeline | Logstash + Elasticsearch | ELK Stack |
| Detection | Random Forest + QSVM | scikit-learn + Qiskit |
| Action | Response Engine + Dashboard | psutil, netsh, PyQt6 |

### Detection Thresholds

| Score | Severity | Automated Response |
|-------|----------|--------------------|
| ≥ 0.80 | **HIGH** | Kill process + Quarantine file + Block network |
| 0.50–0.79 | **MEDIUM** | Quarantine + Admin notification (approval required) |
| < 0.50 | **LOW / SAFE** | Log only |

### Ensemble Weights (default)

```
final_score = 0.6 × RF_score + 0.4 × QSVM_score
```

Dynamic weighting adjusts automatically based on per-model confidence. Falls back to RF-only (weight = 1.0) if QSVM is unavailable.

---

## 2. Installation

### Prerequisites
- Python 3.10+
- pip

### Quick Install

```bash
git clone <repo>
cd quantum-edr
pip install -r requirements.txt
```

### Optional Dependencies

```bash
# Quantum ML (required for QSVM mode)
pip install qiskit qiskit-machine-learning qiskit-aer

# Desktop dashboard
pip install PyQt6 pyqtgraph

# Post-quantum cryptography
pip install liboqs-python  # or: pqcrypto
```

---

## 3. First Run

### Step 1 — Train models

```bash
# Fastest: synthetic data, RF only (no real dataset needed)
python3 training/train_models.py --synthetic --skip-qsvm --skip-tuning

# Full training with QSVM (takes ~15 min, requires real UNSW-NB15)
python3 training/train_models.py

# With quantum mode but using synthetic data
python3 training/train_models.py --synthetic --skip-tuning
```

Training produces in `artifacts/`:
- `rf_model.joblib` — Random Forest
- `qsvm_model.joblib` — Quantum SVM (if trained)
- `ensemble.joblib` — Adaptive ensemble
- `preprocessor.joblib` — Feature preprocessor

### Step 2 — Launch dashboard

```bash
python3 desktop_app/main.py

# With demo mode auto-enabled (no ELK Stack needed)
python3 desktop_app/main.py --demo
```

### Step 3 — (Optional) Start ELK Stack

See [elk_setup.md](elk_setup.md) for full ELK installation guide.

---

## 4. Desktop Application

The application opens with four tabs:

### Dashboard Tab
The main monitoring screen. Contains:

- **Stats Cards** (top row) — total events, HIGH threats, MEDIUM alerts, SAFE processes, quantum status indicator
- **Threat Gauge** (left) — animated circular gauge showing current system threat level (0–100%)
- **Live Timeline** (center) — real-time line chart: safe (green), suspicious (amber), malicious (red) events per tick
- **Model Breakdown** (right) — animated bars showing RF score, QSVM score, and ensemble final score for the latest alert
- **Alert Table** (bottom) — all alerts with search, severity filter, and row click for detail

#### Alert Table Controls

| Control | Action |
|---------|--------|
| Search box | Filter by any text (process name, event type, score) |
| ALL / HIGH / MEDIUM / LOW chips | Filter rows by severity |
| Clear button | Remove all rows (logs are preserved) |
| Double-click row | Open Alert Detail panel |

### Process Tree Tab
Shows all running processes in a parent-child tree hierarchy.
- **Red** processes: PID matches a known HIGH alert
- **Amber** processes: MEDIUM alert association
- Right-click context menu: Kill, Investigate, Quarantine File

### Admin Controls Tab
Manual response actions and management:
- **Kill Process** — enter PID, confirm, terminates immediately
- **Quarantine File** — enter file path, moves to quarantine with SHA256 manifest
- **Block IP** — enter IP address, creates Windows Firewall / iptables rule
- **Quarantine List** — view all quarantined files, restore or delete
- **Response Log** — full history of all automated and manual actions

### Settings Tab
All configuration options. Changes are saved to `config/edr-settings.yaml` and applied immediately without restart.

---

## 5. Demo Mode

Demo mode is designed for **committee evaluations without a real endpoint**. It:
- Generates realistic synthetic security alerts every ~2 seconds
- Simulates attacks from PowerShell, cmd, wscript, mshta, rundll32, regsvr32
- Produces realistic RF and QSVM scores with natural variation
- Shows full end-to-end detection → scoring → response pipeline
- Cannot be distinguished from live mode visually

### Enable Demo Mode

**Option A — Command line:**
```bash
python3 desktop_app/main.py --demo
```

**Option B — UI toggle:**
Click the `⚡ Demo Mode` button in the top header bar.

### What Demo Mode Shows
When active, the purple banner "Demo mode active — synthetic data" appears above the alert table. The threat gauge, timeline chart, model breakdown bars, and alert table all update in real time with synthetic data.

Sample alerts generated:
- `Execution — powershell.exe` (score 0.91, HIGH → Kill + Quarantine)
- `Defense Evasion — mshta.exe` (score 0.88, HIGH → Kill + Quarantine)
- `C2 — wscript.exe` (score 0.79, MEDIUM → Quarantine + Admin approval)
- `Normal Activity — chrome.exe` (score 0.05, LOW → Logged)

---

## 6. Response Actions

### Automated Response (production mode)

When a live alert arrives with HIGH severity:
1. `ProcessManager.kill_process(pid)` — SIGTERM → wait 3s → SIGKILL if needed
2. `FileQuarantine.quarantine(path)` — move file to `quarantine/`, compute MD5+SHA256, save manifest JSON
3. `NetworkIsolator.block_ip(dest_ip)` — `netsh advfirewall` (Windows) or `iptables` (Linux)
4. `AlertNotifier.notify_high(...)` — desktop toast + JSONL log entry

### Dry-Run Mode

No real OS actions are executed. All actions are logged as if they happened.

Enable in Settings → Response Actions → toggle "Dry-run mode".

### Quarantine Storage

Quarantined files land in `quarantine/` (or `~/.quantum-edr/quarantine/`):
```
quarantine/
├── abc123_evil.exe               # renamed with hash prefix
├── abc123_evil.exe.manifest.json # metadata: original path, hashes, timestamp
└── ...
```

### Restoring a Quarantined File

From Admin Controls → Quarantine Manager → select file → Restore.

Or programmatically:
```python
from response.file_quarantine import FileQuarantine
q = FileQuarantine()
q.restore("abc123_evil.exe")
```

---

## 7. ML Model Management

### Training Pipeline

```
load_unsw_nb15() → EDRPreprocessor.fit_transform_split()
  → 60/20/20 stratified split (no leakage guaranteed)
  → EDRRandomForest.train() (5-fold CV, gap check)
  → QSVMClassifier.train() (PCA→6 dims → quantum kernel → SVC)
  → AdaptiveEnsemble (dynamic weights)
  → evaluation reports (confusion matrix, ROC, learning curves)
```

### Anti-Overfitting Proof

The system reports three key metrics after training:

| Metric | Requirement | Typical Value |
|--------|-------------|---------------|
| CV validation accuracy | ≥ 90% | 99.98% |
| Train-val gap | < 5% | 0.02% |
| False positive rate | ≤ 5% | ~0% |

Learning curve plots are saved to `reports/learning_curves.png`.

### Quantum Mode

With Qiskit installed, the QSVM uses:
- **ZZFeatureMap** (2 reps, linear entanglement) as the quantum feature map
- **StatevectorSampler** for exact quantum state simulation (no shot noise)
- **FidelityQuantumKernel** (ComputeUncompute fidelity) for kernel computation
- **SVC with precomputed kernel** for classification

PCA reduces features from 30 → 6 dimensions before quantum encoding. Training uses a stratified subsample of ≤1,500 samples to keep simulation time practical (~5–15 minutes).

### Retraining

```bash
# Quick retrain (RF only, synthetic data)
python3 training/train_models.py --synthetic --skip-qsvm --skip-tuning

# Full retrain (real UNSW-NB15 dataset)
python3 training/train_models.py

# Regenerate evaluation reports from saved artifacts
python3 training/generate_reports.py
```

---

## 8. Admin Controls

### Manual Kill
1. Go to Admin Controls tab
2. Enter the PID in the "Kill Process" field
3. Click Kill — a confirmation dialog appears
4. Confirm — process is terminated immediately (SIGTERM → SIGKILL after 3s)

### Manual Quarantine
1. Go to Admin Controls tab
2. Enter the full file path
3. Click Quarantine
4. File is moved and a manifest is created

### Unblock IP
1. Go to Admin Controls tab
2. Enter the blocked IP address
3. Click Unblock — firewall rule is removed

### Whitelist Management
Processes and IPs that should never be blocked are configured in `config/edr-settings.yaml`:

```yaml
response:
  process_whitelist:
    - "MsMpEng.exe"   # Windows Defender
    - "lsass.exe"     # Local Security Authority
  ip_whitelist:
    - "8.8.8.8"       # Google DNS
    - "10.0.0.1"      # Internal gateway
```

---

## 9. Settings Reference

### Detection Thresholds

| Setting | Default | Description |
|---------|---------|-------------|
| HIGH threshold | 0.80 | Score ≥ this → HIGH severity |
| MEDIUM threshold | 0.50 | Score ≥ this → MEDIUM severity |
| Poll interval | 1 second | How often to query ES / alert queue |

### Ensemble Weights

| Setting | Default | Description |
|---------|---------|-------------|
| RF weight | 0.60 | Random Forest contribution |
| QSVM weight | 0.40 | Quantum SVM contribution |
| Quantum mode | On | Use QSVM if available |
| Dynamic weights | On | Adjust weights by per-model confidence |

### Automated Response

| Setting | Default | Description |
|---------|---------|-------------|
| Auto-kill on HIGH | On | Kill process automatically |
| Auto-quarantine on HIGH | On | Quarantine file automatically |
| Auto-block network on HIGH | On | Block IP automatically |
| Admin approval for MEDIUM | On | Require manual approval for MEDIUM |
| Dry-run mode | Off | Log actions without executing |

---

## 10. Troubleshooting

### Dashboard shows no alerts

1. Check Elasticsearch connection: `curl http://localhost:9200`
2. Enable Demo Mode to verify the UI is working
3. Check `~/.quantum-edr/logs/alerts.jsonl` for logged alerts

### "ML ensemble unavailable" warning

Run training first:
```bash
python3 training/train_models.py --synthetic --skip-qsvm --skip-tuning
```

### QSVM very slow

This is expected — quantum simulation is O(n²) in the number of training samples. With 1,500 samples and 6 qubits, expect 5–15 minutes for kernel computation on a modern CPU.

Reduce `max_train_samples` in `config/edr-settings.yaml`:
```yaml
quantum:
  max_train_samples: 500   # faster but less accurate
```

### Response engine fails to kill process

The agent may not have elevated privileges. On Windows, run as Administrator. On Linux, run as root or with `sudo`.

### Dashboard won't start (PyQt6 error)

```bash
pip install PyQt6 pyqtgraph
# On Linux with no display:
QT_QPA_PLATFORM=offscreen python3 desktop_app/main.py
```

### Port 5044 conflict (Logstash)

Edit `config/logstash.conf` and change the Beats input port:
```conf
input {
  beats { port => 5045 }  # change from 5044
}
```

---

*For architecture details, see [architecture.md](architecture.md).*  
*For ELK Stack installation, see [elk_setup.md](elk_setup.md).*  
*For ML evaluation results, see [evaluation_results.md](evaluation_results.md).*
