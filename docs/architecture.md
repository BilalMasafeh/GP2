# Quantum EDR — Architecture

## Detection Cycle

```
Endpoint                          Detection Server              Admin
   │                                     │                        │
   │  Sysmon Event (XML)                 │                        │
   ├─────────────────────────────►       │                        │
   │  Winlogbeat → Logstash              │                        │
   │  Logstash → Elasticsearch           │                        │
   │                                     │                        │
   │  Feature Extractor                  │                        │
   │  (query ES, build vector)           │                        │
   │                                     │                        │
   │  Random Forest + QSVM              │                        │
   │  Adaptive Ensemble Score            │                        │
   │                                     │                        │
   │  HIGH (>0.80)?                      │                        │
   ├── Kill Process                      │                        │
   ├── Quarantine File                   │                        │
   ├── Block IP (netsh/iptables)         │                        │
   └── Alert → Dashboard ───────────────┼───────────────────────►│
                                         │                        │
   │  MEDIUM (0.50-0.80)?               │                        │
   ├── Quarantine File                   │                        │
   └── Alert + Approval Queue ──────────┼───────────────────────►│
                                         │                     Admin reviews
   │  LOW (<0.50)                       │                        │
   └── Log only                          │                        │
```

## ML Pipeline

```
UNSW-NB15 Dataset (49 features)
         │
    EDRPreprocessor
    ├── Deduplication
    ├── Missing value imputation (median)
    ├── Correlation filter (r > 0.95)
    ├── Mutual info feature selection (top 30)
    └── StandardScaler
         │
   ┌─────┴──────┐
   │            │
Random Forest   PCA (6D) → Quantum Kernel → QSVM
(200 trees)     ZZFeatureMap → FidelityQuantumKernel
   │            │
   └─────┬──────┘
         │
   AdaptiveEnsemble
   score = 0.6×RF + 0.4×QSVM (dynamic weights)
```

## Post-Quantum Cryptography

```
Agent ──── Kyber-768 KEM ───► Server
Agent ──── Dilithium3 SIG ──► Server (authenticate)
Payload ── AES-256-GCM ─────► encrypted transport
```

Fallback chain: Kyber → X25519 → HMAC-SHA256
