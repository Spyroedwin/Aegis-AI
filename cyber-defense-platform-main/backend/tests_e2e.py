"""Backend end-to-end tests.   python -m pytest tests_e2e.py -q
Real Suricata (suricata + /etc/suricata/suricata.yaml) is required for the signature tests; they are
skipped when it is absent. suricatasc (the live engine socket) is simulated, and says so."""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

_tmp = tempfile.mkdtemp()
os.environ.update(
    SECRET_KEY="t" * 40, DATABASE_URL=f"sqlite+aiosqlite:///{_tmp}/t.db", CVE_AUTOSCAN="false",
    AEGIS_MODEL_DIR=f"{_tmp}/models", TRIVY_BIN="definitely-not-installed", AEGIS_MAINTENANCE="false",
    EVIDENCE_DIR=f"{_tmp}/evidence", SURICATA_RULES_FILE=f"{_tmp}/rules/aegis-local.rules", HONEYPOT_TOKEN="hp-secret",
    LAB_CIDRS="10.0.0.0/8", PROTECTED_IPS="203.0.113.250", PCAP_RING_DIR=f"{_tmp}/ring", METRICS_TOKEN="",
    SIG_CORPUS_DIR=f"{_tmp}/corpus", AEGIS_ENV="development", SIG_AUTOVALIDATE="false")
Path(f"{_tmp}/ring").mkdir()

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent / "tools"))
from app.main import app                                    # noqa: E402
from app.core import ratelimit                              # noqa: E402
from app.core.security import create_reset_token, hash_password  # noqa: E402

HAVE_SURICATA = shutil.which("suricata") is not None and Path("/etc/suricata/suricata.yaml").exists()
needs_suricata = pytest.mark.skipif(not HAVE_SURICATA, reason="suricata not installed")


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)


@pytest.fixture(scope="module")
def c():
    with TestClient(app) as client:
        from app.db.database import AsyncSessionLocal
        from app.models.user import User

        async def seed():
            async with AsyncSessionLocal() as db:
                for n, r in (("admin", "admin"), ("analyst", "analyst"), ("viewer", "viewer")):
                    db.add(User(username=n, email=f"{n}@x.io", hashed_password=hash_password(n + "123"), role=r))
                await db.commit()
        asyncio.run(seed())
        yield client


def tok(c, u):
    ratelimit.reset_all()
    r = c.post("/v1/auth/login", json={"username": u, "password": u + "123"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def alert(c, h, **kw):
    body = {"severity": "high", "type": "bruteforce", "src_ip": "203.0.113.9", "dst_ip": "10.0.0.5", "src_port": 50111,
            "dst_port": 22, "confidence": 0.8, "mitre_tactic": "TA0006"}
    body.update(kw)
    r = c.post("/v1/alerts", headers=h, json=body)
    assert r.status_code == 200, r.text
    return r.json()


# ── P0: security / repo health ───────────────────────────────────────────────
def test_every_source_file_compiles_and_has_no_null_bytes():
    import compileall
    root = Path(__file__).parent / "app"
    for f in root.rglob("*.py"):
        assert b"\x00" not in f.read_bytes(), f"null bytes in {f}"
    assert compileall.compile_dir(str(root), quiet=1, force=True)


def test_production_refuses_default_secrets():
    from pydantic import ValidationError
    from app.core.config import Settings
    with pytest.raises((ValidationError, ValueError)):
        Settings(AEGIS_ENV="production", SECRET_KEY="short", DATABASE_URL="sqlite+aiosqlite:///x.db")
    ok = Settings(AEGIS_ENV="production", SECRET_KEY="x" * 40, DATABASE_URL="sqlite+aiosqlite:///x.db",
                  MASTER_PASSWORD="a-real-master-password", DEBUG=False, CORS_ORIGINS="https://dash.example")
    assert ok.AEGIS_ENV == "production"


def test_register_cannot_self_promote(c):
    r = c.post("/v1/auth/register", json={"username": "evil", "email": "e@e.io", "password": "pw123456", "role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "viewer"


def test_reset_token_is_not_a_login(c):
    t = create_reset_token({"sub": "admin", "email": "admin@x.io"})
    assert c.get("/v1/alerts", headers={"Authorization": f"Bearer {t}"}).status_code == 401


def test_login_lockout_and_backoff(c):
    ratelimit.reset_all()
    for _ in range(5):
        assert c.post("/v1/auth/login", json={"username": "viewer", "password": "wrong"}).status_code == 401
    r = c.post("/v1/auth/login", json={"username": "viewer", "password": "viewer123"})
    assert r.status_code == 429 and "Retry-After" in r.headers          # even the right password is blocked
    ratelimit.reset_all()


def test_viewer_cannot_inject_alerts(c):
    r = c.post("/v1/alerts", headers=tok(c, "viewer"), json={"severity": "high", "type": "dos", "src_ip": "1.1.1.1", "dst_ip": "10.0.0.1"})
    assert r.status_code == 403


def test_audit_chain_detects_tampering(c):
    a = tok(c, "admin")
    r = c.get("/v1/audit/verify", headers=a).json()
    assert r["valid"] is True and r["total"] > 0
    assert c.get("/v1/audit", headers=tok(c, "analyst")).status_code == 403
    from sqlalchemy import text
    from app.db.database import AsyncSessionLocal

    async def tamper(sql):
        async with AsyncSessionLocal() as db:
            await db.execute(text(sql)); await db.commit()
    first = c.get("/v1/audit?limit=200", headers=a).json()["data"][-1]
    run(tamper(f"UPDATE audit_log SET actor='mallory' WHERE id={first['id']}"))
    bad = c.get("/v1/audit/verify", headers=a).json()
    assert bad["valid"] is False and bad["broken_at"] == first["id"]
    run(tamper(f"UPDATE audit_log SET actor='{first['actor']}' WHERE id={first['id']}"))
    assert c.get("/v1/audit/verify", headers=a).json()["valid"] is True


def test_attribution_reports_facts_not_identity(c, monkeypatch):
    from app.services import attribution
    async def fake(): return set(), "network blocked"
    monkeypatch.setattr(attribution, "_tor_exits", fake)
    r = c.get("/v1/attribution/203.0.113.9", headers=tok(c, "viewer")).json()
    assert r["history"]["alert_count"] >= 0 and r["tor_exit"]["checked"] is False and "Observed facts only" in r["limits"]
    assert c.get("/v1/attribution/not-an-ip", headers=tok(c, "viewer")).status_code == 422


# ── P1: ML ───────────────────────────────────────────────────────────────────
def test_models_loaded_and_honest_stats(c):
    s = c.get("/v1/model/stats", headers=tok(c, "viewer")).json()
    assert s["models_loaded"] is True and s["metrics_source"] == "synthetic_bootstrap"
    assert s["macro_f1"] and s["per_class"]["brute_force"]["support"] > 0 and "SYNTHETIC" in s["metrics_note"]


def test_manifest_checksums_block_tampered_models():
    from app.ml import predictor
    from app.ml.train_models import MODEL_DIR
    p = MODEL_DIR / "classes.json"
    original = p.read_text()
    try:
        p.write_text(original + " ")
        assert predictor.reload_models() is False and "checksum mismatch" in predictor.models_status()["error"]
    finally:
        p.write_text(original)
    assert predictor.reload_models() is True


def test_campaign_split_has_no_leakage_and_csv_rejects_unknown_labels(tmp_path):
    from app.ml import train_models as T
    df = T.synthetic_dataset()
    tr, te = T.campaign_split(df)
    assert not (set(df.loc[tr, "campaign"]) & set(df.loc[te, "campaign"]))
    f = tmp_path / "d.csv"
    f.write_text("src_port,dst_port,confidence,severity,mitre_tactic,label\n1,2,0.5,low,TA0001,ddos_unknown\n")
    with pytest.raises(ValueError, match="unmapped labels"):
        T.load_csv(f, "x")


# ── P2/P3: detection path, HITL, response ────────────────────────────────────
def test_pipeline_hitl_incident_rl(c):
    a = tok(c, "analyst")
    r = alert(c, a, severity="HIGH", type="bruteforce")
    assert r["type"] == "brute_force" and r["severity"] == "high"
    alert(c, a, severity="HIGH", type="bruteforce")
    q = c.get("/v1/hitl/queue", headers=a).json()["data"]
    assert len([x for x in q if x["target"] == "203.0.113.9"]) == 1, "duplicate HITL actions queued"
    inc = c.get("/v1/incidents", headers=a).json()["data"]
    assert len([i for i in inc if "203.0.113.9" in i["title"]]) == 1, "alerts not correlated"
    hid = [x for x in q if x["target"] == "203.0.113.9"][0]["id"]
    st = c.post(f"/v1/hitl/{hid}/approve", headers=a, json={"note": "ok"})
    assert st.status_code == 200, st.text
    from app.ml.rl_agent import rl_agent
    assert any(k.startswith("brute_force|") for k in rl_agent.q_table)
    assert c.post(f"/v1/hitl/{hid}/approve", headers=a, json={}).status_code == 409      # double-approve is refused


def test_dry_run_is_never_reported_as_success(c, monkeypatch):
    from app.services import response_executor as X
    monkeypatch.setattr(X, "ENFORCE_LINUX", False); monkeypatch.setattr(X, "IS_WINDOWS", False); monkeypatch.setattr(X, "ENFORCING", False)
    a = tok(c, "analyst")
    r = c.post("/v1/hitl", headers=a, json={"action": "block_ip", "target": "198.51.100.77", "risk_score": 0.9, "triggered_by": "manual"})
    assert r.status_code == 200
    out = c.post(f"/v1/hitl/{r.json()['id']}/approve", headers=a, json={}).json()
    assert out["status"] == "dry_run" and out["executed"] is False and out["mode"] == "dry_run"


def test_policy_blocks_unsafe_targets(c):
    a = tok(c, "analyst")
    for body in ({"action": "block_ip", "target": "127.0.0.1"},          # loopback
                 {"action": "block_ip", "target": "203.0.113.250"},      # PROTECTED_IPS
                 {"action": "block_ip", "target": "10.0.0.0/8"},         # CIDR not accepted
                 {"action": "block_ip", "target": "evil.example.com"},   # hostname not accepted
                 {"action": "format_disk", "target": "198.51.100.1"},    # not allowlisted
                 {"action": "counter_scan", "target": "198.51.100.5"}):  # active probe outside the lab
        r = c.post("/v1/hitl", headers=a, json={**body, "risk_score": 0.5, "triggered_by": "t"})
        assert r.status_code == 422, (body, r.text)
    assert c.post("/v1/hitl", headers=tok(c, "viewer"), json={"action": "block_ip", "target": "198.51.100.1",
                                                                "risk_score": .5, "triggered_by": "t"}).status_code == 403


def test_enforced_block_is_verified_ttl_and_rolled_back(c, monkeypatch):
    """iptables is simulated with an in-memory ruleset; the executor's verify/rollback logic is real."""
    from app.services import response_executor as X
    rules = set()
    def fake_run(cmd, timeout=10):
        op, spec = cmd[1], tuple(cmd[2:])
        if op == "-C": return (0, "") if spec in rules else (1, "no such rule")
        if op == "-I": rules.add(spec); return 0, ""
        if op == "-D": rules.discard(spec); return 0, ""
        return 1, "?"
    monkeypatch.setattr(X, "_run", fake_run); monkeypatch.setattr(X, "ENFORCE_LINUX", True); monkeypatch.setattr(X, "ENFORCING", True)
    a, ad = tok(c, "analyst"), tok(c, "admin")
    hid = c.post("/v1/hitl", headers=a, json={"action": "isolate_host", "target": "198.51.100.88", "risk_score": .9, "triggered_by": "t"}).json()["id"]
    out = c.post(f"/v1/hitl/{hid}/approve", headers=a, json={}).json()
    assert out["status"] == "done" and out["verified"] is True and len(rules) == 4          # in, out, fwd src, fwd dst
    rec = c.get(f"/v1/hitl/{hid}/result", headers=a).json()["data"][0]
    assert rec["expires_at"] and rec["rolled_back_at"] is None
    from app.db.database import AsyncSessionLocal
    from app.models.response_record import ResponseRecord
    from sqlalchemy import select, update
    async def age():
        async with AsyncSessionLocal() as db:
            await db.execute(update(ResponseRecord).where(ResponseRecord.id == rec["id"]).values(
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
            await db.commit()
            return await X.expire_responses(db)
    assert run(age()) == 1 and len(rules) == 0                                              # TTL expiry removed every rule
    assert c.get(f"/v1/hitl/{hid}/result", headers=a).json()["data"][0]["rolled_back_at"]


def test_rate_limit_is_real_throttle_not_a_block(c, monkeypatch):
    from app.services import response_executor as X
    seen = []
    def fake_run(cmd, timeout=10):
        seen.append(cmd); return (1, "") if cmd[1] == "-C" else (0, "")
    monkeypatch.setattr(X, "_run", fake_run); monkeypatch.setattr(X, "ENFORCE_LINUX", True)
    ok, verified, out = X._linux_apply("rate_limit", "198.51.100.99")
    flat = " ".join(" ".join(s) for s in seen)
    assert "hashlimit" in flat and "--hashlimit-above" in flat and "DROP" in flat and "OUTPUT" not in flat


def test_pseudo_attack_is_hitl_gated_and_lab_only(c):
    a = tok(c, "analyst")
    assert c.post("/v1/hitl/pseudo", headers=a, json={"action": "recon", "target": "8.8.8.8"}).status_code == 422
    r = c.post("/v1/hitl/pseudo", headers=a, json={"action": "recon", "target": "10.255.255.1"})
    assert r.status_code == 200 and r.json()["status"] == "pending"                           # queued, NOT executed
    assert c.get(f"/v1/hitl/{r.json()['action_id']}/result", headers=a).status_code == 404
    out = c.post(f"/v1/hitl/{r.json()['action_id']}/approve", headers=a, json={}).json()
    assert out["executed"] is True and "open_ports" in out["message"]


def test_auto_response_goes_through_executor(c):
    a = tok(c, "analyst")
    r = alert(c, a, severity="critical", type="scan", src_ip="198.51.100.7", src_port=40000, dst_port=80, confidence=1.0, mitre_tactic="TA0043")
    assert "198.51.100.7" in Path("app/logs/responses.log").read_text()


# ── evidence ─────────────────────────────────────────────────────────────────
def _incident_with_alerts(c, a, src, n=4, dport=8080, atype="malware"):
    ids = [alert(c, a, type=atype, src_ip=src, dst_port=dport, severity="high", src_port=45000 + i)["id"] for i in range(n)]
    inc = [i for i in c.get("/v1/incidents?limit=100", headers=a).json()["data"] if src in i["title"]]
    assert inc, "no incident created"
    return inc[0]["id"], ids


def test_evidence_upload_export_and_synthetic_label(c, tmp_path):
    scapy = pytest.importorskip("scapy.all")
    sys.path.insert(0, str(Path(__file__).parent / "tools"))
    import make_lab_corpus as M
    a = tok(c, "analyst")
    iid, _ = _incident_with_alerts(c, a, "203.0.113.31")
    r = c.get(f"/v1/incidents/{iid}/export?format=pcap", headers=a)                          # nothing captured yet
    assert r.headers["x-evidence-type"] == "synthetic-demo" and "SYNTHETIC" in r.headers["content-disposition"]
    p = tmp_path / "e.pcap"; scapy.wrpcap(str(p), M.http_exploit("203.0.113.31"))
    up = c.post(f"/v1/incidents/{iid}/evidence", headers=a, files={"file": ("e.pcap", p.read_bytes())})
    assert up.status_code == 200 and up.json()["packets"] == 6 and up.json()["intact"] is True
    ex = c.get(f"/v1/incidents/{iid}/export?format=pcap", headers=a)
    import hashlib
    assert ex.headers["x-evidence-type"] == "captured" and ex.headers["x-evidence-sha256"] == hashlib.sha256(ex.content).hexdigest()
    assert c.post(f"/v1/incidents/{iid}/evidence", headers=a, files={"file": ("x.pcap", b"not a pcap at all......")}).status_code == 422
    assert c.post(f"/v1/incidents/{iid}/evidence", headers=a, files={"file": ("x.pcapng", b"\x0a\x0d\x0d\x0a" + b"\0" * 40)}).status_code == 422
    assert c.post(f"/v1/incidents/{iid}/evidence", headers=tok(c, "viewer"), files={"file": ("e.pcap", p.read_bytes())}).status_code == 403


def test_carve_from_rolling_capture(c, tmp_path):
    scapy = pytest.importorskip("scapy.all")
    import make_lab_corpus as M
    a = tok(c, "analyst")
    iid, ids = _incident_with_alerts(c, a, "203.0.113.32", dport=22, atype="brute_force")
    from app.db.database import AsyncSessionLocal
    from app.models.alert import Alert
    from sqlalchemy import select
    async def ts():
        async with AsyncSessionLocal() as db:
            return (await db.execute(select(Alert.timestamp).where(Alert.id == ids[0]))).scalar()
    now = run(ts()).replace(tzinfo=timezone.utc).timestamp()
    pk = M.syn_burst("203.0.113.32", 22, n=10) + M.syn_burst("203.0.113.99", 22, n=10)          # second source must be excluded
    for i, p_ in enumerate(pk): p_.time = now + i * 0.1
    scapy.wrpcap(f"{_tmp}/ring/cap0.pcap", pk)
    r = c.post(f"/v1/incidents/{iid}/evidence/carve", headers=a)
    assert r.status_code == 200 and r.json()["packets"] == 10 and r.json()["kind"] == "carved_pcap"


# ── P4: honeypot / sandbox ───────────────────────────────────────────────────
def test_honeypot_ingestion(c):
    evt = {"logtype": 4002, "src_host": "203.0.113.70", "src_port": 51111, "dst_host": "10.0.0.9", "dst_port": 22,
           "node_id": "hp1", "utc_time": "2026-11-10 10:00:00.000000", "logdata": {"USERNAME": "root", "PASSWORD": "toor"}}
    assert c.post("/v1/honeypot/events", json=evt).status_code == 401
    assert c.post("/v1/honeypot/events", json=evt, headers={"X-Honeypot-Token": "wrong"}).status_code == 401
    r = c.post("/v1/honeypot/events", json=evt, headers={"X-Honeypot-Token": "hp-secret"})
    assert r.status_code == 200 and r.json()["alert_id"]
    got = c.get("/v1/alerts?type=honeypot", headers=tok(c, "viewer")).json()["data"]
    assert got and got[0]["severity"] == "critical" and got[0]["src_ip"] == "203.0.113.70"
    assert "toor" not in json.dumps(got)                                                      # captured password is not echoed back
    assert c.post("/v1/honeypot/events", json={"logtype": 1001, "src_host": ""}, headers={"X-Honeypot-Token": "hp-secret"}).json() == {"ignored": True}


def test_sandbox_disabled_and_ioc_extraction(c):
    a = tok(c, "analyst")
    assert c.post("/v1/sandbox/submit", headers=a, files={"file": ("s.bin", b"MZ")}).status_code == 503
    from app.services.sandbox import extract_iocs
    iocs = extract_iocs({"info": {"score": 8.5}, "target": {"file": {"sha256": "ab" * 32}},
                         "network": {"hosts": [{"ip": "1.2.3.4"}], "domains": [{"domain": "evil.test"}], "http": [{"uri": "http://evil.test/x"}]},
                         "dropped": [{"name": "a.exe", "sha256": "cd" * 32, "size": 3}], "signatures": [{"name": "injects_process", "severity": 3}]})
    assert iocs["hosts"] == ["1.2.3.4"] and iocs["domains"] == ["evil.test"] and iocs["counts"]["dropped"] == 1


# ── P5: signature lifecycle (real Suricata) ──────────────────────────────────
@pytest.fixture(scope="module")
def corpus():
    pytest.importorskip("scapy.all")
    import make_lab_corpus as M
    M.build(Path(os.environ["SIG_CORPUS_DIR"]))


@pytest.fixture()
def fake_engine(monkeypatch):
    """Simulated suricatasc: tracks how many rules the 'engine' loaded from the managed file."""
    from app.services import sig_deploy as D
    state = {"loaded": 7000, "base": 7000, "fail_reload": False}
    def count():
        f = Path(os.environ["SURICATA_RULES_FILE"])
        return sum(1 for l in f.read_text().splitlines() if l and not l.startswith("#")) if f.exists() else 0
    def counts():
        return {"loaded": state["base"] + count(), "failed": 0}
    def reload():
        if state["fail_reload"]:
            raise D.DeployError("engine refused reload")
        return counts()
    monkeypatch.setattr(D, "engine_rule_counts", counts); monkeypatch.setattr(D, "reload_engine", reload)
    return state


@needs_suricata
def test_lint_and_engine_reject_bad_rules():
    from app.services import sig_rules as R
    for bad in ('drop tcp any any -> any 80 (msg:"x"; content:"abcdefgh"; sid:9000001; rev:1;)',
                'alert tcp any any -> any any (msg:"x"; sid:9000001; rev:1;)',
                'alert tcp any any -> any 80 (msg:"x"; content:"ab"; sid:9000001; rev:1;)',
                'alert tcp any any -> any 80 (msg:"x"; pcre:"/a+/"; sid:9000001; rev:1;)',
                'alert tcp any any -> any 80 (msg:"x"; content:"abcdefgh"; sid:5; rev:1;)'):
        with pytest.raises(R.RuleLintError):
            R.lint_rule(bad)
    assert R.suricata_test('alert tcp any any -> any 80 (msg:"x"; content:"abcdefgh"; sid:9000001; rev:1;)')["ok"]
    assert not R.suricata_test('alert tcp any any -> any 80 (msg:"x"; content:"abcdefgh"; bogus_kw:1; sid:9000001; rev:1;)')["ok"]


@needs_suricata
def test_no_evidence_means_no_invented_signature(c, corpus):
    a = tok(c, "analyst")
    iid, _ = _incident_with_alerts(c, a, "203.0.113.41", atype="malware")
    r = c.post("/v1/signatures/generate", headers=a, json={"incident_id": iid}).json()
    assert r["data"] == [] and "no packet evidence" in r["message"]


@needs_suricata
def test_payload_signature_end_to_end(c, corpus, fake_engine, tmp_path):
    import make_lab_corpus as M
    from scapy.all import wrpcap
    a, ad = tok(c, "analyst"), tok(c, "admin")
    iid, _ = _incident_with_alerts(c, a, "203.0.113.42", n=6, dport=8080, atype="c2")
    p = tmp_path / "ep.pcap"; wrpcap(str(p), M.http_exploit("203.0.113.42"))
    assert c.post(f"/v1/incidents/{iid}/evidence", headers=a, files={"file": ("ep.pcap", p.read_bytes())}).status_code == 200

    gen = c.post("/v1/signatures/generate", headers=a, json={"incident_id": iid}).json()
    assert gen["data"], gen
    sig = gen["data"][0]
    assert sig["validated"] is True and sig["origin"] == "evidence" and sig["sid"] >= 9000000
    detail = c.get(f"/v1/signatures/{sig['id']}", headers=a).json()
    v = detail["validation"]
    assert v["fidelity"]["all_detected"] and v["benign"]["alerts"] == 0 and v["benign"]["n"] >= 4
    assert v["heldout"]["n"] == 2 and v["heldout"]["recall"] == 1.0                           # unseen beacon variants (corpus/positive/c2)
    assert v["benign"]["pcaps"][0]["sha256"] and detail["provenance"]["evidence_summary"]["evidence"][0]["sha256"]
    assert "X-Aegis-Exploit" in detail["rule"] or "shellcode" in detail["rule"] or "content" in detail["rule"]

    # analyst cannot deploy; admin can; regenerating is deduplicated
    assert c.post(f"/v1/signatures/{sig['id']}/approve", headers=a).status_code == 403
    dep = c.post(f"/v1/signatures/{sig['id']}/approve", headers=ad)
    assert dep.status_code == 200 and dep.json()["status"] == "canary" and dep.json()["deployment"]["rules_after"] - dep.json()["deployment"]["rules_before"] == 1
    assert sig["rule"].split("content:")[1][:12] in Path(os.environ["SURICATA_RULES_FILE"]).read_text()
    assert c.post("/v1/signatures/generate", headers=a, json={"incident_id": iid}).json()["data"] == []   # dedup
    assert c.get(f"/v1/signatures/{sig['id']}", headers=a).json()["provenance"]["deployment"]["file_sha256"]

    rb = c.post(f"/v1/signatures/{sig['id']}/rollback", headers=ad, json={"reason": "test"})
    assert rb.status_code == 200 and rb.json()["status"] == "rolled_back"
    assert sig["rule"].split("content:")[1][:12] not in Path(os.environ["SURICATA_RULES_FILE"]).read_text()
    ev = [e["event"] for e in c.get("/v1/audit?event=signature&limit=50", headers=ad).json()["data"]]
    assert {"signature.generate", "signature.deploy", "signature.rollback"} <= set(ev)


@needs_suricata
def test_rate_signature_from_observed_traffic_and_benign_fp_blocks_it(c, corpus, tmp_path):
    import make_lab_corpus as M
    from scapy.all import wrpcap
    a = tok(c, "analyst")
    iid, _ = _incident_with_alerts(c, a, "203.0.113.43", n=5, dport=22, atype="brute_force")
    p = tmp_path / "bf.pcap"; wrpcap(str(p), M.syn_burst("203.0.113.43", 22, n=40, step=0.2))
    c.post(f"/v1/incidents/{iid}/evidence", headers=a, files={"file": ("bf.pcap", p.read_bytes())})
    g = c.post("/v1/signatures/generate", headers=a, json={"incident_id": iid}).json()
    sig = g["data"][0]
    assert sig["validated"] is True
    rule = c.get(f"/v1/signatures/{sig['id']}", headers=a).json()["rule"]
    assert "threshold:type both, track by_src" in rule and "flags:S" in rule and "dport" not in rule
    # now force a rule that WOULD hit benign traffic and prove validation refuses it
    from app.db.database import AsyncSessionLocal
    from app.models.signature import Signature
    from app.services.sig_validate import validate_signature
    from sqlalchemy import select
    async def mutate():
        async with AsyncSessionLocal() as db:
            s = (await db.execute(select(Signature).where(Signature.id == sig["id"]))).scalar_one()
            s.rule = rule.replace("count", "count 1,", 1).replace("count 1, ", "count ").split("count")[0] + \
                     "count 1, seconds 60; classtype:attempted-recon; sid:%d; rev:1;)" % s.sid
            s.status = "pending"
            return await validate_signature(db, s)
    rep = run(mutate())
    assert rep["passed"] is False and any("benign" in f or "lint" in f or "rejected" in f for f in rep["failures"]), rep["failures"]


@needs_suricata
def test_failed_reload_restores_previous_ruleset(c, corpus, fake_engine, tmp_path):
    import make_lab_corpus as M
    from scapy.all import wrpcap
    a, ad = tok(c, "analyst"), tok(c, "admin")
    iid, _ = _incident_with_alerts(c, a, "203.0.113.44", n=6, dport=8080, atype="malware")
    p = tmp_path / "ep2.pcap"; wrpcap(str(p), M.http_exploit("203.0.113.44", marker=b"X-Other-Marker: zzz-unique-9981"))
    c.post(f"/v1/incidents/{iid}/evidence", headers=a, files={"file": ("ep.pcap", p.read_bytes())})
    sig = c.post("/v1/signatures/generate", headers=a, json={"incident_id": iid}).json()["data"][0]
    rules_file = Path(os.environ["SURICATA_RULES_FILE"])
    before = rules_file.read_text() if rules_file.exists() else ""
    fake_engine["fail_reload"] = True
    r = c.post(f"/v1/signatures/{sig['id']}/approve", headers=ad)
    assert r.status_code == 409 and "refused" in r.json()["detail"]
    assert (rules_file.read_text() if rules_file.exists() else "") == before                  # file restored byte-for-byte
    assert c.get(f"/v1/signatures/{sig['id']}", headers=a).json()["status"] == "pending"      # never claimed deployed


@needs_suricata
def test_canary_auto_rollback_on_analyst_false_positives(c, corpus, fake_engine, tmp_path):
    import make_lab_corpus as M
    from scapy.all import wrpcap
    from app.db.database import AsyncSessionLocal
    from app.services.sig_deploy import evaluate_canaries
    a, ad = tok(c, "analyst"), tok(c, "admin")
    iid, _ = _incident_with_alerts(c, a, "203.0.113.45", n=6, dport=8080, atype="malware")
    p = tmp_path / "ep3.pcap"; wrpcap(str(p), M.http_exploit("203.0.113.45", marker=b"X-Third-Marker: qqq-unique-5521"))
    c.post(f"/v1/incidents/{iid}/evidence", headers=a, files={"file": ("ep.pcap", p.read_bytes())})
    sig = c.post("/v1/signatures/generate", headers=a, json={"incident_id": iid}).json()["data"][0]
    assert c.post(f"/v1/signatures/{sig['id']}/approve", headers=ad).status_code == 200
    ids = [alert(c, a, type="malware", src_ip="198.51.100.150", signature_id=sig["sid"], severity="medium")["id"] for _ in range(6)]
    for i in ids:
        assert c.patch(f"/v1/alerts/{i}/disposition", headers=a, json={"disposition": "false_positive"}).status_code == 200
    async def go():
        async with AsyncSessionLocal() as db:
            return await evaluate_canaries(db)
    ev = run(go())
    assert ev and ev[0]["event"] == "rolled_back" and "false-positive ratio" in ev[0]["reason"]
    assert c.get(f"/v1/signatures/{sig['id']}", headers=a).json()["status"] == "rolled_back"


# ── CVE patch / Windows subprocess regression ────────────────────────────────
def test_cve_patch_never_uses_asyncio_subprocesses(c, monkeypatch):
    """uvicorn --reload on Windows uses a loop where asyncio subprocesses raise NotImplementedError."""
    import asyncio
    async def boom(*a, **k): raise NotImplementedError
    monkeypatch.setattr(asyncio, "create_subprocess_exec", boom)
    import subprocess
    monkeypatch.setenv("PIP_BREAK_SYSTEM_PACKAGES", "1")                       # test sandbox only (externally-managed python)
    pre = subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--disable-pip-version-check", "tabulate==0.8.9"],
                         capture_output=True, text=True)
    if pre.returncode != 0:
        pytest.skip("cannot reach a package index: " + pre.stderr[-120:])
    from app.db.database import AsyncSessionLocal
    from app.models.cve import CVE
    from app.services import cve_scanner
    async def go():
        async with AsyncSessionLocal() as db:
            cve = CVE(cve_id="CVE-TEST-0001", severity="high", component="tabulate", current_version="0.8.9", fix_version="0.9.0", patchable=True)
            db.add(cve); await db.commit()
            return await cve_scanner.patch_package(db, cve)
    r = run(go())
    assert r["status"] == "done" and r["restart_required"] is True, r
    from importlib import metadata
    assert metadata.version("tabulate") == "0.9.0"


def test_cve_patch_failure_is_reported_not_500(c):
    h = tok(c, "admin")
    from app.db.database import AsyncSessionLocal
    from app.models.cve import CVE
    async def add():
        async with AsyncSessionLocal() as db:
            db.add(CVE(cve_id="CVE-TEST-0002", severity="high", component="this-package-does-not-exist-aegis", current_version="1.0.0",
                       fix_version="1.0.1", patchable=True)); await db.commit()
    run(add())
    r = c.post("/v1/cves/CVE-TEST-0002/patch", headers=h)
    assert r.status_code == 200 and r.json()["status"] == "failed" and "manual_command" in r.json()


def test_procs_helper_handles_missing_commands():
    from app.core import procs
    rc, out, err = procs.run_sync(["definitely-not-a-command-aegis"])
    assert rc == -2 and "not found" in err


# ── chat guardrail ───────────────────────────────────────────────────────────
class _Req:
    def __init__(self, host, xff=None):
        self.client = type("C", (), {"host": host})()
        self.headers = {"x-forwarded-for": xff} if xff else {}


def test_my_ip_guardrail_detection():
    from app.services.chat_guard import is_my_ip_question as q
    for yes in ("what's my ip", "Whats my IP address?", "what is my public ip", "show me my ip", "my ip?", "which ip am I on"):
        assert q(yes), yes
    for no in ("block my ip", "what is the ip of google.com", "check reputation of 8.8.8.8", "what is my ip 8.8.8.8",
               "explain how ip addresses work", "trace my ip back to my isp"):
        assert not q(no), no


def test_my_ip_answers_from_connection_and_ignores_spoofed_headers(monkeypatch):
    from app.core.config import settings
    from app.services.chat_guard import my_ip_answer
    assert "203.0.113.7" in my_ip_answer(_Req("203.0.113.7")) and "public" in my_ip_answer(_Req("203.0.113.7"))
    assert "private" in my_ip_answer(_Req("192.168.1.20"))
    assert "localhost" in my_ip_answer(_Req("127.0.0.1")) and "localhost" in my_ip_answer(_Req("::1"))
    assert "198.51.100.9" in my_ip_answer(_Req("::ffff:198.51.100.9"))
    assert "6.6.6.6" not in my_ip_answer(_Req("203.0.113.7", xff="6.6.6.6"))            # untrusted peer: header ignored
    monkeypatch.setattr(settings, "TRUSTED_PROXIES", "10.0.0.0/8")
    a = my_ip_answer(_Req("10.0.0.2", xff="6.6.6.6, 203.0.113.50, 10.0.0.3"))
    assert "203.0.113.50" in a and "6.6.6.6" not in a                                  # right-most untrusted hop wins


def test_chat_endpoint_never_calls_the_model_for_my_ip(c, monkeypatch):
    from app.api.routes import ai_chat
    async def boom(*a, **k): raise AssertionError("LLM must not be called")
    monkeypatch.setattr(ai_chat, "call_ollama", boom)
    r = c.post("/v1/ai/chat", headers=tok(c, "viewer"), json={"message": "what's my ip?"}).json()
    assert r["guardrail"] == "my_ip" and "IP" in r["response"] or "connection" in r["response"] or "address" in r["response"]


# ── REAL engine: live Suricata + real suricatasc (no stubs) ───────────────────
@pytest.fixture()
def live_engine(monkeypatch, tmp_path):
    if not HAVE_SURICATA or not shutil.which("suricatasc"):
        pytest.skip("suricata/suricatasc not installed")
    import subprocess, re as _re
    from app.core.config import settings
    rules_dir = tmp_path / "rules"; rules_dir.mkdir()
    rules_file = rules_dir / "aegis-local.rules"; rules_file.write_text("# AEGIS managed ruleset\n")
    sock = tmp_path / "cmd.socket"
    yaml = Path("/etc/suricata/suricata.yaml").read_text()
    yaml = _re.sub(r"(?m)^default-rule-path:.*$", f"default-rule-path: {rules_dir}", yaml)
    yaml = _re.sub(r"(?m)^rule-files:\n  - .*$", "rule-files:\n  - aegis-local.rules", yaml)
    yaml = _re.sub(r"(?m)^(unix-command:\n  enabled: )\w+\n  filename: .*$", rf"\1yes\n  filename: {sock}", yaml)
    cfg = tmp_path / "suricata.yaml"; cfg.write_text(yaml)
    proc = subprocess.Popen(["suricata", "-c", str(cfg), f"--unix-socket={sock}", "-l", str(tmp_path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    from app.services import sig_deploy as D
    monkeypatch.setattr(settings, "SURICATA_CONFIG", str(cfg)); monkeypatch.setattr(settings, "SURICATA_SOCKET", str(sock))
    monkeypatch.setattr(settings, "SURICATA_RULES_FILE", str(rules_file))
    monkeypatch.setitem(D._socket_cache, "path", None)
    for _ in range(60):
        try:
            if sock.exists() and D.engine_rule_counts() is not None:
                break
        except Exception:
            pass
        time.sleep(0.5)
    else:
        proc.kill(); pytest.skip("could not start a live suricata in this environment")
    yield rules_file
    proc.terminate()
    try: proc.wait(10)
    except Exception: proc.kill()


@needs_suricata
def test_real_engine_deploy_and_rollback_end_to_end(c, corpus, live_engine, tmp_path):
    """Real suricata -T, real pcap replay, real suricatasc reload + stats polling. Nothing stubbed."""
    import make_lab_corpus as M
    from scapy.all import wrpcap
    from app.services import sig_deploy as D
    a, ad = tok(c, "analyst"), tok(c, "admin")
    st = c.get("/v1/signatures/engine/status", headers=a).json()
    assert st["ready"] is True, st["checks"]
    assert D.engine_rule_counts()["loaded"] == 0
    iid, _ = _incident_with_alerts(c, a, "203.0.113.46", n=6, dport=8080, atype="c2")
    p = tmp_path / "live.pcap"; wrpcap(str(p), M.http_exploit("203.0.113.46"))
    c.post(f"/v1/incidents/{iid}/evidence", headers=a, files={"file": ("live.pcap", p.read_bytes())})
    sig = c.post("/v1/signatures/generate", headers=a, json={"incident_id": iid}).json()["data"][0]
    assert sig["validated"] is True
    r = c.post(f"/v1/signatures/{sig['id']}/approve", headers=ad)
    assert r.status_code == 200 and r.json()["status"] == "canary", r.text
    assert D.engine_rule_counts() == {"loaded": 1, "failed": 0}                              # the RUNNING engine has the rule
    assert f"sid:{sig['sid']}" in live_engine.read_text()
    rb = c.post(f"/v1/signatures/{sig['id']}/rollback", headers=ad, json={"reason": "live test"})
    assert rb.status_code == 200
    assert D.engine_rule_counts()["loaded"] == 0 and f"sid:{sig['sid']}" not in live_engine.read_text()


# ── signature push: reload race, auto-validate, diagnostics ──────────────────
def test_engine_reload_is_polled_not_read_immediately(monkeypatch):
    """ruleset-reload-nonblocking returns before the rules load; the old code read the count at once and rolled back."""
    from app.services import sig_deploy as D
    from app.core.config import settings
    monkeypatch.setattr(settings, "SIG_RELOAD_TIMEOUT", 5)
    seq = iter([{"loaded": 10, "failed": 0}, {"loaded": 10, "failed": 0}, {"loaded": 10, "failed": 0}, {"loaded": 11, "failed": 0}])
    monkeypatch.setattr(D, "engine_rule_counts", lambda: next(seq))
    assert D._wait_for_counts({"loaded": 10, "failed": 0}, 1) == {"loaded": 11, "failed": 0}
    monkeypatch.setattr(settings, "SIG_RELOAD_TIMEOUT", 1)
    monkeypatch.setattr(D, "engine_rule_counts", lambda: {"loaded": 10, "failed": 0})
    with pytest.raises(D.DeployError, match="did not apply the new ruleset.*rule-files"):
        D._wait_for_counts({"loaded": 10, "failed": 0}, 1)


@needs_suricata
def test_approve_auto_validates_template_signature_and_deploys(c, corpus, fake_engine):
    a, ad = tok(c, "analyst"), tok(c, "admin")
    alert(c, a, severity="critical", type="brute_force", src_ip="198.51.100.120", dst_port=22, confidence=0.95)   # queues HITL + template signature
    sigs = c.get("/v1/signatures?status=pending", headers=a).json()["data"]
    sig = [x for x in sigs if x["origin"] == "template" and ":22" in (x["generated_from"] or "")][0]
    assert sig["validated"] is False                                                           # nobody validated it yet
    r = c.post(f"/v1/signatures/{sig['id']}/approve", headers=ad)                              # ...but approve must still work
    assert r.status_code == 200 and r.json()["status"] == "canary", r.text
    assert "aegis" in Path(os.environ["SURICATA_RULES_FILE"]).read_text().lower() or sig["rule"].split("sid:")[1][:7] in Path(os.environ["SURICATA_RULES_FILE"]).read_text()


@needs_suricata
def test_approve_reports_why_validation_failed(c, corpus):
    a, ad = tok(c, "analyst"), tok(c, "admin")
    alert(c, a, severity="critical", type="malware", src_ip="198.51.100.121", dst_port=445, confidence=0.95)
    sig = [x for x in c.get("/v1/signatures?status=pending", headers=a).json()["data"] if ":445" in (x["generated_from"] or "")][0]
    r = c.post(f"/v1/signatures/{sig['id']}/approve", headers=ad)
    assert r.status_code == 409 and r.json()["detail"].startswith("Validation failed: ") and len(r.json()["detail"]) > 25   # says WHY


def test_engine_status_explains_what_is_missing(c, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "SURICATASC_BIN", "no-such-suricatasc")
    st = c.get("/v1/signatures/engine/status", headers=tok(c, "analyst")).json()
    assert st["ready"] is False and any(ch["name"] == "suricatasc binary" and ch["fix"] for ch in st["checks"])
    assert c.get("/v1/signatures/engine/status", headers=tok(c, "viewer")).status_code == 403


# ── WSL routing ──────────────────────────────────────────────────────────────
def test_wsl_prefix_translates_windows_paths_and_wraps_commands(monkeypatch):
    from app.core.config import settings
    from app.services import sig_rules as R
    monkeypatch.setattr(settings, "SURICATA_EXEC_PREFIX", "wsl -d Ubuntu-Suricata --")
    assert R.engine_prefix() == ["wsl", "-d", "Ubuntu-Suricata", "--"]
    assert R.to_engine_path(r"E:\sem 5\Sem7\x.pcap") == "/mnt/e/sem 5/Sem7/x.pcap"
    assert R.to_engine_path("/etc/suricata/suricata.yaml") == "/etc/suricata/suricata.yaml"
    seen = []
    monkeypatch.setattr(R, "_run", lambda cmd, timeout=120: (seen.append(cmd) or (0, "1 rules successfully loaded, 0 rules failed")))
    assert R.suricata_test('alert tcp any any -> any 80 (msg:"x"; content:"abcdefgh"; sid:9000001; rev:1;)')["ok"]
    assert seen[0][:5] == ["wsl", "-d", "Ubuntu-Suricata", "--", "suricata"]
    monkeypatch.setattr(settings, "SURICATA_EXEC_PREFIX", "")
    assert R.to_engine_path(r"E:\x") == r"E:\x"


# ── observability + CVE ──────────────────────────────────────────────────────
def test_metrics_and_health(c):
    m = c.get("/metrics").text
    for name in ("aegis_hitl_pending", "aegis_model_loaded 1.0", "aegis_alerts{", "aegis_http_requests_total", "aegis_signatures{"):
        assert name in m, name
    h = c.get("/health/ready").json()
    assert h["components"]["database"]["status"] == "ok" and h["components"]["ml_models"]["status"] == "ok"
    assert c.get("/health").json() == {"status": "ok"}


def test_real_retrain(c):
    h = tok(c, "admin")
    assert c.post("/v1/ai/training/toggle", headers=h, json={"active": True}).json()["mode"] == "real"
    for _ in range(90):
        s = c.get("/v1/model/stats", headers=h).json()
        if not s["training_active"]:
            break
        time.sleep(1)
    assert not s["training_active"] and s["model_version"] != "v1.1", s


def test_cves_contract_and_scan_degrades(c):
    h = tok(c, "admin")
    r = c.get("/v1/cves", headers=h).json()
    assert {"data", "total", "page", "pages"} <= set(r)
    assert c.post("/v1/cves/scan", headers=h).status_code == 200
    assert c.post("/v1/cves/CVE-0/patch", headers=h).status_code == 404
    assert c.post("/v1/cves/scan", headers=tok(c, "analyst")).status_code == 403
