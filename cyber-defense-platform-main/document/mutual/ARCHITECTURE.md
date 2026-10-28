# Aegis AI — System Architecture

> Version 1.0 | Day 1 | Status: Agreed

---

## System Overview

Aegis AI is a layered autonomous cyber defense platform. The system ingests raw network traffic and logs, processes them through a machine learning pipeline, makes risk-scored decisions via an autonomous engine, and surfaces everything to operators through a real-time React dashboard. All autonomous actions are gated by a human-in-the-loop (HITL) approval queue before execution.

---

## High-Level Component Map

## High-Level Architecture

![High Level Architecture](../images/High-Level%20Architecture.png)

---

## Component Descriptions

### Network Layer

- **Suricata IDS** — deep packet inspection, rule-based threat detection, generates alerts and PCAPs
- **Wazuh SIEM** — log aggregation from all VMs, correlation engine, insider threat rules
- **OpenCanary** — fake SSH, SMB, and admin panel honeypots; honeytokens for early breach detection
- **Kali + Ubuntu VMs** — isolated internal lab network; Kali used for simulated attack generation

### Backend Layer

- **FastAPI** — primary API server; handles all REST endpoints, WebSocket server, JWT auth middleware, role enforcement
- **PCAP Pipeline** — PyShark captures raw traffic; Pandas extracts features; normalization and noise removal before model input
- **ML Models** — Isolation Forest for unsupervised anomaly detection; XGBoost for supervised attack classification (>85% accuracy target); Python scoring layer for insider threats
- **Decision Engine** — maps detected attack types to response actions; assigns risk scores; routes high-risk actions to HITL queue; feeds outcomes back to RL agent
- **Cuckoo Sandbox** — isolated VM for dynamic malware analysis; auto-receives honeypot captures; extracts IOCs and attacker tooling
- **RL Agent** — reward/punishment loop based on HITL approve/deny feedback; triggers auto-retraining on model drift; manages model versioning
- **Signature Generator** — AI creates new Suricata rules from Cuckoo sandbox reports and threat intel; routes to HITL-style approve/reject queue
- **Threat Intel Aggregator** — queries VirusTotal, AbuseIPDB, Shodan; caches results 1 hour; cross-references IOCs against live alert history
- **Trivy** — scans stack dependencies for CVEs; caches results 6 hours; exposes patchable flag for safe one-click updates

### Frontend Layer

- **React / Next.js** — SPA dashboard with JWT-based RBAC; dark mode; responsive layout
- **WebSocket consumer** — connects to `wss://api.farhaankhan.dev/v1/ws/alerts`; buffers up to 200 live alerts
- **Mock server (msw)** — enables frontend development before backend endpoints are live
- **Vis.js** — renders attack chain graphs from `GET /incidents/:id/chain` node+edge format
- **Recharts / D3** — attack type breakdown charts, traffic anomaly graphs, threat map

### Infrastructure Layer

- **Caddy** — automatic HTTPS/TLS, reverse proxy from `farhaankhan.dev` and `api.farhaankhan.dev` to respective services
- **Cloudflare** — CDN, WAF rules, DDoS protection in front of the dashboard
- **GitHub Actions** — CI/CD pipeline; frontend auto-deploys to VPS on merge to `main`
- **Prometheus + Grafana** — metrics collection and dashboard panels for health, alert volume, model accuracy, and response time

---

## Communication Protocols

| Channel                | Protocol           | Used For                        |
| ---------------------- | ------------------ | ------------------------------- |
| Dashboard ↔ API        | HTTPS REST         | All data queries, mutations     |
| Dashboard ↔ API        | WSS WebSocket      | Live alert stream               |
| Backend ↔ Suricata     | Unix socket / file | Rule reload, alert intake       |
| Backend ↔ Wazuh        | REST API           | Log queries, rule management    |
| Backend ↔ Cuckoo       | REST API           | Sample submission, report fetch |
| Backend ↔ Threat Intel | HTTPS REST         | VirusTotal, AbuseIPDB, Shodan   |

---

## Security Boundaries

- All inter-service communication within the VPS stays on localhost or an internal network interface
- No external traffic reaches the lab VMs directly — all routed through Suricata and Wazuh
- Cuckoo sandbox runs in a fully isolated VM with no outbound internet access
- Pseudo-attack modules are HITL-gated and restricted to the lab network only
- Secrets managed via environment variables; never committed to the repository
- Audit log written for every HITL decision, rule toggle, and patch action

---

_Both devs reviewed and agreed this architecture on Day 1 of the sprint._
