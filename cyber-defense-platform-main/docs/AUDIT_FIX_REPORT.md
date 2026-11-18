# Audit fix report (backend)

Maps each work package of *AEGIS Technical & Patent Readiness Audit* to what was changed, where, and how it is tested.
All tests: `cd backend && python -m pytest tests_e2e.py -q` (31 tests; signature tests use real Suricata and skip without it).

| WP | Done | Code | Test |
|----|------|------|------|
| P0 | Role escalation closed; reset tokens no longer log in; CORS allowlist; production fail-closed config; login lockout/backoff; hash-chained audit log; viewer/analyst gating; attribution null-byte files replaced by a real module; compileall + null-byte test | `core/security.py`, `core/config.py`, `core/ratelimit.py`, `services/audit.py`, `services/attribution.py` | `test_register_*`, `test_reset_token_*`, `test_login_lockout_*`, `test_audit_chain_*`, `test_production_*`, `test_every_source_file_*` |
| P1 | Canonical feature schema; one feature builder for train+predict; campaign-grouped holdout; per-class P/R/F1, macro-F1, confusion matrix, ECE; manifest with artifact SHA-256 + env versions + data provenance; load refuses tampered artifacts; verified-label retraining (no circular sensor labels); CSV import rejects unknown labels; old pickle trainer removed | `ml/features.py`, `ml/train_models.py`, `ml/predictor.py` | `test_models_loaded_*`, `test_manifest_*`, `test_campaign_split_*` |
| P2 | Bridge: env config, canonical types, real event time/proto/sid, rotation, retry buffer; alert `event_time`; real PCAP evidence store (upload, carve from rolling capture, SHA-256, integrity check); export never passes a fabricated PCAP as evidence; deep `/health/ready`; Prometheus `/metrics` | `suricata_bridge.py`, `services/pcap.py`, `services/evidence.py`, `core/metrics.py` | `test_evidence_*`, `test_carve_*`, `test_metrics_and_health` |
| P3 | Action/target allowlist + protected assets; executor verifies (iptables -C / netsh show) before reporting success; dry-run and unsupported are never "success"; real rate limiting (hashlimit); TTL + automatic rollback; atomic approve/deny; pseudo-attack modules lab-only and HITL-gated; every decision audited | `core/policy.py`, `services/response_executor.py`, `services/pseudo_attacks.py`, `api/routes/hitl.py` | `test_policy_*`, `test_enforced_block_*`, `test_dry_run_*`, `test_rate_limit_*`, `test_pseudo_attack_*` |
| P4 | OpenCanary ingestion (token-authenticated) + bridge + lab config; optional Cuckoo/CAPE client with IOC extraction (disabled unless `CUCKOO_URL`) | `api/routes/honeypot.py`, `opencanary_bridge.py`, `deploy/`, `services/sandbox.py` | `test_honeypot_*`, `test_sandbox_*` |
| P5 | Evidence-grounded candidates (common payload / observed rate); optional LLM proposals that are only ever *proposals*; lint -> Suricata `-T` -> replay on source evidence, held-out positives and benign corpus; fails closed; staged deploy with verified reload, automatic restore on failure, canary monitoring from analyst dispositions, automatic rollback, provenance chain | `services/sig_*.py`, `api/routes/signatures.py` | `test_payload_signature_*`, `test_rate_signature_*`, `test_failed_reload_*`, `test_canary_*`, `test_no_evidence_*` |
| P6 | Reproducible leave-one-out harness (template vs evidence vs evidence+gate) | `tools/eval_signature_pipeline.py` | run it |
| P7 | Not code. See "For the patent agent" below | - | - |

## Known limits (do not overstate these)
* **Bundled data is synthetic.** `ml` bootstrap data and `app/corpus` (from `tools/make_lab_corpus.py`) prove the machinery, not real-world accuracy. Replace with real captures/labelled data; manifests and validation reports record the hashes.
* **Live engine reload is simulated in tests** (`suricatasc` stub). Real `suricata -T` and pcap replay are exercised for real. Run one manual end-to-end deploy against your Suricata before demoing.
* **Isolation = network quarantine** at the enforcement point (INPUT/OUTPUT/FORWARD), not endpoint isolation.
* Windows cannot rate-limit; `rate_limit` fails closed unless `RATE_LIMIT_FALLBACK_BLOCK=true`.
* Audit chain is serialised per process; for several API workers add a DB-level lock around the chain head.
* The eval harness shows the gate accepted every evidence-derived rule on the tiny synthetic corpus - it has not yet been shown to *reject* harmful rules except in the unit test. A hard, adversarial benign corpus is needed for a meaningful result.
* Flow-level datasets (CICIDS2017 etc.) are not usable with the current alert-level feature schema; that needs a PyShark flow-feature pipeline and a second model.

## Frontend contract changes (tell the frontend)
* `POST /signatures/{id}/approve` now returns `{status: "canary", ...}` and may return **409** (not validated / reload failed). New statuses: `canary`, `rolled_back`, `validation_failed`. `GET /signatures` rows carry `validated`, `validation_failures`, `origin`, `sid`.
* `POST /hitl/{id}/approve` returns `status` = `done | dry_run | failed` plus `mode`, `verified`; **409** if not pending.
* Export PCAP: check `X-Evidence-Type` (`captured` vs `synthetic-demo`) and show it.
* New: `/signatures/generate`, `/signatures/{id}`, `/validate`, `/rollback`, `/alerts/{id}/disposition`, `/hitl/pseudo`, `/hitl/{id}/result`, `/incidents/{id}/evidence[/carve]`, `/audit`, `/audit/verify`, `/attribution/{ip}`, `/honeypot/events`, `/sandbox/*`, `/cves/scan`. See `document/openapi.yaml`.
* Frontend `.env.local`: copy `frontend/.env.example` (otherwise it targets the production URL).

## For the patent agent (P7)
Not legal advice and not a novelty claim. The audit's own prior-art warning stands: "LLM generates Suricata rules" is already published work. What this repository now *implements and tests* that a prior-art search should be compared against: evidence-bound candidate derivation from incident packets, a fail-closed replay gate (source evidence + held-out positives + benign corpus), verified-reload staged deployment with analyst-feedback-driven canary rollback, and a hash-chained provenance record linking evidence -> candidate -> validation -> approval -> deployment -> outcome. `tools/eval_signature_pipeline.py` and `tests_e2e.py` are the reproducible evidence; you still need a real corpus, baselines and an independent test set (audit §8) before any claim.

## Post-phase-1 fixes (CVE patch + signatures not reaching Suricata)
Root causes found and fixed (each has a regression test):
* **CVE patch 500 (`NotImplementedError`)** - `asyncio.create_subprocess_exec` is unsupported on the event loop `uvicorn --reload` uses on Windows. All subprocesses now go through `core/procs.py` (thread + `subprocess.run`). Failures return a readable message and the exact manual `pip` command; success reports `restart_required`.
* **Signatures "pushed" but nothing in the engine** - (1) `ruleset-reload-nonblocking` returns before rules load, but the count was read immediately, so a *successful* deploy was judged failed and rolled back; it now polls `ruleset-stats` until the engine really applied the change. (2) Validation/replay ran `suricata` with the live `suricata.yaml`; with `unix-command` enabled each run recreated the command socket and orphaned the running engine's (-> "connection refused" on every later reload); those runs now use `--set unix-command.enabled=no`. (3) Ubuntu's `suricata.yaml` socket path differs from `suricatasc`'s default; the socket is now auto-detected (or `SURICATA_SOCKET`).
* **Approve silently did nothing** - the page reverted optimistically and swallowed errors, and a deployed rule (`canary`) crashed the page (no style entry for the status). The page now shows the server's answer/refusal, supports canary/rolled_back/validation_failed, and has a rollback button. Approve now validates first if the rule was never validated.
* **Diagnostics** - `GET /v1/signatures/engine/status` (also shown as a banner on the Signatures page) lists every prerequisite with its fix; logged at startup.
* New test `test_real_engine_deploy_and_rollback_end_to_end` runs against a **live Suricata with the real `suricatasc`** (no stubs).
