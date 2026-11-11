# Aegis AI — Autonomous Cyber Defense Platform

> Autonomous AI-powered cyber defense platform with real-time threat detection, ML-based attack classification, and a human-in-the-loop response engine.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Frontend](https://img.shields.io/badge/Frontend-React%20%2B%20TypeScript-61DAFB?logo=react)](./frontend)
[![API](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi)](https://api.farhaankhan.dev/v1)
[![Status](https://img.shields.io/badge/Status-In%20Development-yellow)]()

---

## Overview

Aegis AI is a full-stack autonomous security platform that combines machine learning, real-time network analysis, and a human-in-the-loop (HITL) decision engine to detect, classify, and respond to cyber threats. Built as a 14-day 2-person sprint project.

| Layer    | Owner        | Stack                                                           |
| -------- | ------------ | --------------------------------------------------------------- |
| Frontend | Frontend Dev | React, Next.js, TypeScript, Tailwind, D3, Recharts, Vis.js      |
| Backend  | Backend Dev  | Python, FastAPI, Suricata, Wazuh, scikit-learn, XGBoost, Cuckoo |

---

## Features

- **Real-time alert feed** — WebSocket-powered live detection stream with severity classification
- **ML attack classifier** — XGBoost model targeting >85% accuracy across DoS, brute force, port scan, C2, and malware beacon categories
- **Anomaly detection** — Isolation Forest trained on the CICIDS2017 dataset
- **Insider threat detection** — Behavior profiling, privilege escalation, and lateral movement detection via Wazuh rules
- **HITL decision engine** — Risk-scored autonomous response actions gated by human approval
- **Honeypot network** — OpenCanary fake SSH, SMB, and admin panels with honeytoken support
- **Malware sandbox** — Cuckoo sandbox with auto-submission and IOC extraction pipeline
- **AI signature generation** — Automatic Suricata rule creation from sandbox reports with RL feedback loop
- **Threat intelligence** — VirusTotal, AbuseIPDB, and Shodan IOC enrichment
- **CVE auto-patching** — Trivy vulnerability scanner with one-click non-breaking patch support
- **Forensic exports** — PCAP, JSON, and PDF incident export with Vis.js attack chain graphs
- **Role-based access control** — Admin, Analyst, and Viewer roles enforced on every endpoint

---

## Project Structure

```
aegis-ai/
├── frontend/          # React + TypeScript dashboard (Vite)
├── document/          # Project plan and OpenAPI contract
├── .gitignore
├── README.md
└── LICENSE
```

---

## API

| Environment | Base URL                                 |
| ----------- | ---------------------------------------- |
| Production  | `https://api.farhaankhan.dev/v1`         |
| Staging     | `https://staging-api.farhaankhan.dev/v1` |
| Local dev   | `http://localhost:8000/v1`               |

All endpoints require a `Bearer <jwt>` header except `POST /auth/login`. Full API contract is available in [`document/openapi.yaml`](./document/openapi.yaml).

**WebSocket:** `wss://api.farhaankhan.dev/v1/ws/alerts?token=<jwt>`

---

## Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

Runs on `http://localhost:5173` by default.

### Key Dependencies

| Package            | Purpose                               |
| ------------------ | ------------------------------------- |
| `react-router-dom` | Client-side routing                   |
| `recharts`         | Attack charts and traffic graphs      |
| `d3`               | Threat map visualizations             |
| `vis-network`      | Attack chain graph (Vis.js)           |
| `axios`            | HTTP client                           |
| `jwt-decode`       | JWT role claim parsing                |
| `tailwindcss`      | Utility-first styling                 |
| `msw`              | Mock API server for day-1 development |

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

## 14-Day Sprint Timeline

| Days  | Milestone                                        |
| ----- | ------------------------------------------------ |
| 1–2   | Lab setup, domain, CI/CD, data pipeline          |
| 3–4   | ML models, decision engine, HITL queue           |
| 5     | Honeypots, malware sandbox, insider detection    |
| 6–7   | Buffer — integration testing and polish          |
| 8–9   | Dashboard UI, forensics, staging environment     |
| 10    | Production deploy, observability                 |
| 11–12 | RL agent, CVE patching, threat intel, signatures |
| 13–14 | End-to-end walkthrough, attack simulation demo   |

---

## Live

- **Dashboard:** [farhaankhan.dev](https://farhaankhan.dev)
- **API:** [api.farhaankhan.dev/v1](https://api.farhaankhan.dev/v1)

---

## License

MIT © 2026 — see [LICENSE](./LICENSE) for details.
