# PhantomFlow
**Research prototype: ML-based detection of covert channels in encrypted network traffic from metadata only.**

A research prototype that aims to detect C2 beaconing, DNS tunnelling and data exfiltration from packet and flow metadata, without decrypting traffic. Only the flow-level detector has been evaluated on public data, and it does not yet generalise across networks: see [Evaluation results and limits](#evaluation-results-and-limits).

---

## Architecture Overview

```mermaid
flowchart TD
    A["Packets or a capture file"] --> B["Capture: one record per flow (Scapy)"]
    B --> C["Kafka"]
    C --> D["Pipeline: timing, TLS, DNS and byte features"]
    D --> E1["Models: LSTM, XGBoost (DNS), Isolation Forest, two-stage C2 filter, meta-learner"]
    D --> E2["Rules: scans, beacon timing, TLS fingerprints, brute force, ..."]
    E1 & E2 --> F["Suppression rules"]
    F --> G["PostgreSQL + Redis, SIEM (CEF)"]
    G --> H["API and analyst dashboard, blocking only after approval"]
```

What each part does, and which files are not connected yet: [docs/architecture.md](docs/architecture.md).

---

## Quick Start

Needs Python 3.11 or 3.12, Docker with Compose and about 8 GB of RAM. [docs/setup.md](docs/setup.md) explains each step, sign-in and settings.

```bash
git clone https://github.com/Ashin-06/PhantomFlow.git
cd PhantomFlow
pip install -r requirements.txt
cp .env.example .env
# In .env: set the passwords and JWT_SECRET. For a local trial also ENV=dev and ALLOW_DEV_LOGIN=true

docker compose --env-file .env -f docker/docker-compose.yml up -d   # Kafka, Redis, PostgreSQL, Prometheus, Grafana
python -m pipeline.orchestrator                                     # terminal 1
uvicorn api.main:app --host 127.0.0.1 --port 8000                   # terminal 2
```

When the pipeline logs `Kafka consumer connected`, send it a synthetic capture:

```bash
python -m lab.sample_pcap sample.pcap
python -m capture.pcap_fallback --pcap sample.pcap
```

Open <http://127.0.0.1:8000/dashboard/index.html> and sign in with any name and the password `dev`. The beacon, DNS tunnel, upload and port scan in the capture raise alerts. So does most of its ordinary browsing: false positives of the C2 model.

Trained models are included. To train them again (optional, downloads data):

```bash
python -m train.run_online --max_rows 100000
```

`docker/docker-compose.prod.yml` is a sketch of a replicated deployment and does not start as it is.

---

## Training Datasets

Training uses online streaming — data is fetched and processed chunk-by-chunk without downloading entire files.

| Dataset | Content | Rows |
|---------|---------|------|
| CICIDS 2017 (Mon-Fri) | Benign, Botnet C2, DoS, Exfil | ~2.1M |
| CICIDS 2018 (S3) | Botnet, Infiltration | ~1M |
| CTU-13 (Scenarios 1, 9) | Neris botnet C2. Background flows are unlabelled and are excluded in `evaluation/`. | ~4M |
| UNSW-NB15 | Backdoors, Shellcode | ~175K |
| DNS Exfil (Zeek log) | DNS tunneling | ~50K |

---

## Detection Capabilities

| Threat | Technique | MITRE TTP |
|--------|-----------|-----------|
| C2 Beaconing | Interval regularity, LSTM on IAT sequences, JA3 fingerprints | T1071.001, T1573 |
| DNS Tunneling | Shannon entropy, bigram analysis | T1048.003, T1071.004 |
| Data Exfiltration | Upload ratio anomaly, IsolationForest | T1041, T1048 |
| Port scan, brute force, lateral movement, ransomware | Rules on connection rates and ports | T1046, T1110, T1021, T1486 |

These are the methods used, not measured results: see the next section.

---

## Evaluation results and limits

The evaluation of record is `python -m evaluation.run` (pinned in
`evaluation/config.toml`; data fetched with sha256 checks by
`python -m evaluation.download`). Full tables and the reasoning behind them are
in [docs/EVALUATION.md](docs/EVALUATION.md). The audit that led to it is in
[docs/AUDIT.md](docs/AUDIT.md).

Summary, with XGBoost on the 7 flow features that CICIDS2017 and CTU-13 share,
without the destination port, and with thresholds chosen on validation only:

| Setting | PR-AUC | F1 | FPR |
|---|---|---|---|
| CICIDS2017, all attacks vs benign, time split | 0.993 | 0.983 | 0.002 |
| CTU-13 scenario 9 (Neris, family seen in training), scenario split | 0.990 | 0.952 | 0.256 |
| CTU-13 scenario 8 (Murlo, unseen family), scenario split | 0.841 | 0.383 | 0.267 |
| Train CICIDS2017, test CTU-13 scenario 9 | 0.918 | 0.000 | 0.000 |
| Train CTU-13, test CICIDS2017 botnet | 0.002 | 0.001 | 0.885 |

PR-AUC must be read against prevalence: 0.861 on CTU-13 s9, 0.078 on s8 and
0.0005 for the CICIDS2017 botnet test.

What this means:

* **Within one dataset** the flow features separate attacks well. CICIDS2017
  contains known shortcuts, though; the destination port alone separates its
  botnet class at ROC-AUC 0.995.
* **Across datasets the detector does not generalise.** A threshold calibrated
  on one dataset either never fires on the other or flags most benign flows.
  The feature-to-label relation reverses between the two datasets.
* **Per-capture normalisation and class weighting were tested and did not
  help** (negative results in docs/EVALUATION.md).
* **Not evaluated:** the TLS, JA3/JA4, QUIC, DoH and DNS-tunnelling features, the
  LSTM beacon detector, the Isolation Forest exfiltration detector and the
  stacked ensemble, and the rule detectors. The public flow datasets used here do not contain the inputs
  those components need. No claim is made about their detection performance. On
  the synthetic sample capture the C2 model flags most of the ordinary browsing.
* Earlier figures (`eval/eval_*.json`, `eval/final_results.json`, and a former
  "CICIDS 2018 F1 1.000" and "100% recall" in this README) came from flawed
  evaluations: model selection on the test set, single-class samples and
  label-mapping bugs. They are superseded.

API and dashboard regression tests: `python -m pytest -q` (see
[audit notes](docs/audit-2026-10-09.md)).

## Project Structure

```
phantomflow/
├── api/                    # FastAPI backend, JWT auth, roles
│   ├── auth.py             # JWT verification + LDAP/AD integration
│   └── routes/
│       └── response.py     # Approve and undo blocks
├── capture/
│   └── pcap_fallback.py    # Packets or a capture file → flows → Kafka
├── config/
│   ├── logging.py          # Structured JSON logging → ELK
│   └── secrets.py          # AWS Secrets Manager / Vault integration
├── dashboard/              # Frontend UI
├── docker/
│   ├── docker-compose.yml         # Dev: single-node
│   └── docker-compose.prod.yml    # Sketch of a replicated setup, not runnable
├── features/               # Feature extraction (timing, TLS, DNS, bytes)
├── lab/                    # Dataset tools
│   ├── sample_pcap.py      # Writes a synthetic capture to try the pipeline
│   ├── online_datasets.py  # Streaming dataset registry (URLs + configs)
│   ├── stream_reader.py    # HTTP/S3 streaming reader
│   └── feature_adapter.py  # Per-dataset column normalization
├── models/                 # ML model implementations
│   ├── lstm_beacon.py      # LSTM beacon detector
│   ├── dns_classifier.py   # XGBoost DNS tunnel classifier
│   ├── exfil_detector.py   # IsolationForest exfil detector
│   └── ensemble.py         # Stacking ensemble + SHAP + MITRE
├── monitoring/
│   ├── drift_detector.py   # KS-test + ADWIN concept drift detection
│   └── metrics.py          # Prometheus metrics (not exposed yet)
├── pipeline/
│   ├── orchestrator.py     # Kafka consumer → ML inference → alerts
│   ├── db_layer.py         # Async PostgreSQL (asyncpg connection pool)
│   ├── suppression.py      # Analyst suppression rules engine
│   ├── active_response.py  # Approved IP blocks with nftables
│   └── schema.sql          # Full PostgreSQL schema
├── sensors/
│   └── manager.py          # Sensor registry (not used yet)
├── tests/                  # See docs/development.md
└── train/
    ├── run_online.py        # ← START HERE: trains all models
    ├── online_trainer.py    # Streaming incremental trainer
    ├── online_evaluator.py  # Held-out dataset evaluation
    ├── validation_pipeline.py # 8-check pre-training validator
    ├── model_registry.py   # MLflow promotion gates
    ├── federated.py        # Federated averaging (multi-org)
    └── active_learning.py  # Uncertainty sampling for analyst review
```

---

## Security Architecture

- **JWT**: RS256 when a key pair is configured, otherwise HS256 with a secret of at least 32 characters
- **Roles**: analyst, tier3 and admin, from Active Directory groups
- **Secrets**: AWS Secrets Manager / HashiCorp Vault integration in `config/secrets.py`. Local setups read `JWT_SECRET` and other values from `.env`.
- **Active Response**: nothing is blocked automatically. Analysts queue actions and a tier3 analyst approves them. IP blocks can be enforced with Linux nftables; this is off by default. See [docs/active-response.md](docs/active-response.md).
- **Suppression**: CIDR + port + SNI regex rules to reduce alert fatigue
- **Audit Log**: response actions are recorded with the approving analyst (append-only by convention, not enforced by the database).

---

## Research components (experimental)

These modules exist as code but have **not** been evaluated end to end:

- **Federated learning** (`train/federated.py`): weight averaging across deployments.
- **Active learning** (`train/active_learning.py`): uncertainty sampling for analyst review.
- **Concept drift detection** (`monitoring/drift_detector.py`): ADWIN and KS tests.
- **Cross-dataset validation**: implemented in `evaluation/`. It currently shows
  that the model does **not** generalise from CICIDS2017 to CTU-13 (see above).

## Audited API and dashboard setup

The API no longer accepts the `demo` token. Configure a random `JWT_SECRET`
(at least 32 characters; do not use the example placeholder) or provide matching
`JWT_PUBLIC_KEY` and `JWT_PRIVATE_KEY` PEM strings. Signing and verification
use RS256 when a public key is configured, otherwise HS256.

For a local-only development session, explicitly set `ENV=dev` and
`ALLOW_DEV_LOGIN=true`. Sign in with a nonempty username and password `dev`.
This creates an **analyst** session. Training and database reset require an
administrator. Production login uses configured Active Directory groups.

For API/dashboard development without the ML/capture packages:

```sh
pip install -r requirements-api.txt
python -m pytest -q
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

`/health` checks the API process; `/ready` checks PostgreSQL and Redis and returns
503 when either is unavailable. Start services before the API; restart the API
after restoring a database that was unavailable at startup. The Redis alert
subscription reconnects automatically. The dashboard reports outages and retains
last-known data; it does not substitute synthetic detections or training results.
**Export alerts** downloads the currently loaded feed (up to 50 alerts), not the
entire database. **Sign out** clears the session from the current browser tab.

WebSocket clients must send `{"token":"<access_token>"}` as their first message
within five seconds. Unauthenticated and expired sessions are closed.

Response actions can be queued for review. Approving one returns 501 and changes
nothing unless `RESPONSE_PROVIDER=nftables` is set
([docs/active-response.md](docs/active-response.md)). An action is shown as
executed only after the firewall confirmed it.

See [audit notes](docs/audit-2026-10-09.md) for verification and remaining limits.
