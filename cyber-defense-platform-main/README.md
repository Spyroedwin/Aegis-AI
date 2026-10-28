# Aegis AI — Autonomous Cyber Defense Platform

> Autonomous AI-powered cyber defense platform with real-time threat detection, ML-based attack classification, and a human-in-the-loop response engine.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Backend](https://img.shields.io/badge/Backend-FastAPI%20%2B%20Python%203.12-009688?logo=fastapi)](./backend)
[![Frontend](https://img.shields.io/badge/Frontend-React%20%2B%20TypeScript-61DAFB?logo=react)](./frontend)
[![Status](https://img.shields.io/badge/Status-In%20Development-yellow)]()

---

## Overview

Aegis AI is a full-stack autonomous security platform that combines machine learning, real-time network analysis, and a human-in-the-loop (HITL) decision engine to detect, classify, and respond to cyber threats.

| Layer    | Stack                                                                 |
| -------- | ---------------------------------------------------------------------- |
| Frontend | React, TypeScript, Vite, Tailwind, Recharts, D3, Vis.js                |
| Backend  | Python 3.12, FastAPI, SQLAlchemy (async SQLite), JWT/RBAC, Suricata    |
| ML       | XGBoost classifier, Isolation Forest anomaly detection, tabular RL agent |

---

## Features

- **Real-time alert feed** — WebSocket-powered live detection stream with severity classification
- **ML attack classifier** — XGBoost across 7 categories: `port_scan`, `brute_force`, `dos`, `c2`, `malware`, `insider`, `normal`
- **Anomaly detection** — Isolation Forest trained alongside the classifier
- **Decision engine** — Composite risk scoring routes actions to autonomous execution or a HITL approve/deny queue
- **RL agent** — Tabular Q-learning (epsilon-greedy) that retrains from analyst approve/deny feedback
- **Suricata bridge** — Tails Suricata's `eve.json` and forwards alerts into the detection pipeline (`backend/suricata_bridge.py`)
- **Attack simulation suite** — `nmap` / `hydra` / `hping3`-based detection test runnable from WSL Kali (`backend/aegis_attack_suite.sh`)
- **CVE scanning** — Trivy scans the whole project on a schedule and populates the CVE tab (`backend/trivy_scan.py`)
- **AI signature generation** — Suricata rules authored from sandbox/threat-intel data, with RL feedback on approve/reject
- **Forensic exports** — PCAP, JSON, and PDF incident export with Vis.js attack chain graphs
- **Role-based access control** — Admin, Analyst, and Viewer roles enforced on every endpoint

---

## Project Structure

```
cyber-defense-platform/
├── backend/
│   ├── app/                    # FastAPI app (routes, models, ML, decision engine)
│   ├── .env                    # backend config (not committed — see Setup)
│   ├── requirements.txt
│   ├── init_db.py              # create tables
│   ├── seed_users.py           # seed admin/analyst/viewer accounts
│   ├── bootstrap_models.py     # generates app/ml/models/*.pkl if missing
│   ├── trivy_scan.py           # CVE scanner, also runs on a schedule at startup
│   ├── suricata_bridge.py      # tails eve.json -> POST /v1/alerts
│   └── aegis_attack_suite.sh   # attack simulation / detection test (run from WSL Kali)
├── frontend/
│   ├── src/
│   └── .env.local              # frontend config (not committed — see Setup)
├── document/                   # project plan and OpenAPI contract
├── start-aegis.ps1             # one-command launcher (Windows)
├── .gitignore
├── README.md
└── LICENSE
```

---

## Quick Start (Windows)

The fastest path. From the project root, in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\start-aegis.ps1
```

On first run this will:
- generate `backend\.env` and `frontend\.env.local` if they don't exist
- create a Python venv and install backend dependencies
- create the database and seed default users
- train bootstrap ML models if `app\ml\models\*.pkl` are missing (see [ML Models](#ml-models) below)
- run `npm install` for the frontend
- start the backend, frontend, Ollama (if installed), and Suricata + its bridge (if a WSL distro has Suricata installed)

Flags: `-SkipSuricata`, `-SkipOllama`, `-Reinstall`.

| Service   | URL                          |
| --------- | ----------------------------- |
| Dashboard | http://localhost:5173         |
| API docs  | http://localhost:8000/docs    |
| Ollama    | http://localhost:11434        |

**Default login:** `admin / admin123` (also `analyst/analyst123`, `viewer/viewer123`)

> Change `MASTER_PASSWORD` in `backend\.env` before any real deployment or demo — the shipped default is for local dev only.

---

## Manual Setup

If you're not on Windows, or want to understand what the script automates:

### Backend

```bash
cd backend
python -m venv venv
source venv/bin/activate        # or venv\Scripts\activate on Windows
pip install -r requirements.txt

cp .env.example .env            # then edit SECRET_KEY, MASTER_PASSWORD, etc.

python init_db.py               # create tables
python seed_users.py            # seed default users

# ML models: app/ml/models/*.pkl are gitignored by default (large/trained files).
# If they aren't present in your copy of the repo, generate them:
python bootstrap_models.py

export PYTHONPATH=$PWD
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Frontend

```bash
cd frontend
cp .env.example .env.local      # VITE_API_URL / VITE_WS_URL — default points at localhost:8000
npm install
npm run dev
```

Runs on `http://localhost:5173`.

### Suricata bridge (WSL / Linux, optional)

Only needed if you want real network traffic detected, not just the dashboard working against seeded/API data.

```bash
# In the WSL distro running Suricata:
pip install httpx --break-system-packages
export AEGIS_BASE=http://<windows-host-ip>:8000
export AEGIS_EVE_LOG=/var/log/suricata/eve.json
export AEGIS_ADMIN_USER=admin
export AEGIS_ADMIN_PASS=admin123
python3 suricata_bridge.py
```

The bridge auto-detects common `eve.json` locations, forwards new `alert` events as they're written, rate-limits to protect the backend from a single SYN-flood burst, and handles Suricata log rotation. See the docstring in `backend/suricata_bridge.py` for env var details.

### Attack simulation (WSL Kali, optional)

Tests the full detection pipeline with real traffic (port scan, bounded brute force, bounded flood, C2 beacon simulation), then checks whether alerts actually landed and whether the ML model meets its accuracy target:

```bash
chmod +x aegis_attack_suite.sh
sudo apt install -y nmap hping3 hydra jq   # if missing
./aegis_attack_suite.sh --dry-run          # sanity check first
./aegis_attack_suite.sh
```

See the flags and env vars documented at the top of `backend/aegis_attack_suite.sh`. Note that detection only works end-to-end if Suricata's monitored interface actually sees the attack traffic — see the script's output for diagnostics if "Detection: alerts recorded" fails.

### CVE scanning

Requires the [Trivy](https://github.com/aquasecurity/trivy) CLI on PATH (`winget install AquaSecurity.trivy` on Windows). Runs automatically on backend startup and every `AEGIS_CVE_SCAN_INTERVAL_HOURS` (default 6). To run it manually:

```bash
cd backend
python trivy_scan.py
```

---

## ML Models

- Trained models live at `backend/app/ml/models/*.pkl` and are gitignored by default except for the project's committed baseline (see `.gitignore`).
- `bootstrap_models.py` trains an Isolation Forest + XGBoost classifier. If real datasets (NSL-KDD / UNSW-NB15 / TON-IoT) are present under `backend/app/ml/datasets/`, it trains on those; otherwise it falls back to synthetic traffic in the same feature space the predictor uses at runtime, so the backend still functions end-to-end without the real datasets.
- **The synthetic-data accuracy figure the bootstrap script prints is not a real-world benchmark** — it's only meaningful once trained on real data. Run `python bootstrap_models.py --force` after adding datasets to `app/ml/datasets/` to retrain on them.

---

## API

| Environment | Base URL                    |
| ----------- | ----------------------------- |
| Local dev   | `http://localhost:8000/v1`    |

All endpoints require a `Bearer <jwt>` header except `POST /auth/login`. Full API contract is available in [`document/openapi.yaml`](./document/openapi.yaml).

**WebSocket:** `ws://localhost:8000/v1/ws/alerts?token=<jwt>`

---

## Role Permissions

| Action                      | Admin | Analyst | Viewer |
| --------------------------- | :---: | :-----: | :----: |
| View alerts & incidents     |  ✅   |   ✅    |   ✅   |
| Export forensic evidence    |  ✅   |   ✅    |   ❌   |
| HITL approve / deny         |  ✅   |   ✅    |   ❌   |
| Toggle response rules       |  ✅   |   ❌    |   ❌   |
| Toggle AI training          |  ✅   |   ❌    |   ❌   |
| Approve / reject signatures |  ✅   |   ❌    |   ❌   |
| One-click CVE patch         |  ✅   |   ❌    |   ❌   |

Backend enforces all permissions via middleware. Frontend hides controls based on the `role` claim in the JWT.

---

## Known Limitations

- The RL feedback loop currently passes the current state as the next state, which constrains true temporal-difference learning.
- `GET /model/stats` accuracy is a fixed demo value in parts of the pipeline rather than a fully live measurement — verify against `backend/app/api/routes/model.py` before quoting it anywhere official.
- NSL-KDD has no native `c2` or `insider` samples; these classes are synthesized during training when using real datasets too.

---

## License

MIT © 2026 — see [LICENSE](./LICENSE) for details.
