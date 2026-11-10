"""End-to-end smoke test: python -m pytest tests_e2e.py -q   (uses a throwaway SQLite DB)"""
import os, time, tempfile
_tmp = tempfile.mkdtemp()
os.environ.update(SECRET_KEY="t" * 40, DATABASE_URL=f"sqlite+aiosqlite:///{_tmp}/t.db",
                  CVE_AUTOSCAN="false", AEGIS_MODEL_DIR=f"{_tmp}/models", TRIVY_BIN="definitely-not-installed")
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.security import create_reset_token
from app.core.security import hash_password


@pytest.fixture(scope="module")
def c():
    with TestClient(app) as client:
        import asyncio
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
    r = c.post("/v1/auth/login", json={"username": u, "password": u + "123"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_models_loaded_and_stats(c):
    h = tok(c, "viewer")
    s = c.get("/v1/model/stats", headers=h).json()
    assert s["models_loaded"] is True and s["accuracy"] > 0.8
    assert s["metrics_source"].startswith("synthetic")
    assert c.get("/health").json()["models_loaded"] is True


def test_register_cannot_self_promote(c):
    r = c.post("/v1/auth/register", json={"username": "evil", "email": "e@e.io", "password": "pw123456", "role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "viewer"


def test_reset_token_is_not_a_login(c):
    t = create_reset_token({"sub": "admin", "email": "admin@x.io"})
    assert c.get("/v1/alerts", headers={"Authorization": f"Bearer {t}"}).status_code == 401


def test_viewer_cannot_inject_alerts(c):
    r = c.post("/v1/alerts", headers=tok(c, "viewer"), json={"severity": "high", "type": "dos", "src_ip": "1.1.1.1", "dst_ip": "10.0.0.1"})
    assert r.status_code == 403


def test_pipeline_hitl_incident_rl(c):
    a = tok(c, "analyst")
    body = {"severity": "HIGH", "type": "bruteforce", "src_ip": "203.0.113.9", "dst_ip": "10.0.0.5",
            "src_port": 50111, "dst_port": 22, "confidence": 0.8, "mitre_tactic": "TA0006"}
    r = c.post("/v1/alerts", headers=a, json=body); assert r.status_code == 200, r.text
    assert r.json()["type"] == "brute_force" and r.json()["severity"] == "high"
    c.post("/v1/alerts", headers=a, json=body)  # same source again
    q = c.get("/v1/hitl/queue", headers=a).json()["data"]
    assert len([x for x in q if x["target"] == "203.0.113.9"]) == 1, "duplicate HITL actions queued"
    inc = c.get("/v1/incidents", headers=a).json()["data"]
    assert len([i for i in inc if "203.0.113.9" in i["title"]]) == 1, "alerts not correlated into one incident"
    hid = q[0]["id"]
    r = c.post(f"/v1/hitl/{hid}/approve", headers=a, json={"note": "ok"}); assert r.status_code == 200, r.text
    st = c.get("/v1/model/stats", headers=a).json()["rl_agent"]
    assert st["total_feedback"] == 1 and st["states_learned"] >= 1
    from app.ml.rl_agent import rl_agent
    assert any(k.startswith("brute_force|") for k in rl_agent.q_table), "feedback updated the wrong state"


def test_auto_response_actually_executes(c):
    a = tok(c, "analyst")
    r = c.post("/v1/alerts", headers=a, json={"severity": "critical", "type": "scan", "src_ip": "198.51.100.7",
               "dst_ip": "10.0.0.5", "src_port": 40000, "dst_port": 80, "confidence": 1.0, "mitre_tactic": "TA0043"})
    assert r.status_code == 200
    from pathlib import Path
    log = Path("app/logs/responses.log").read_text()
    assert "198.51.100.7" in log


def test_real_retrain(c):
    h = tok(c, "admin")
    assert c.post("/v1/ai/training/toggle", headers=h, json={"active": True}).json()["mode"] == "real"
    for _ in range(60):
        s = c.get("/v1/model/stats", headers=h).json()
        if not s["training_active"]:
            break
        time.sleep(1)
    assert not s["training_active"] and s["model_version"] == "v1.2", s


def test_cves_contract_and_scan_degrades(c):
    h = tok(c, "admin")
    r = c.get("/v1/cves", headers=h).json()
    assert {"data", "total", "page", "pages"} <= set(r)
    assert c.post("/v1/cves/scan", headers=h).status_code == 200
    assert c.post("/v1/cves/CVE-0/patch", headers=h).status_code == 404
    assert c.post("/v1/cves/scan", headers=tok(c, "analyst")).status_code == 403
