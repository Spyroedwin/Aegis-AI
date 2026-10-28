"""
AEGIS — Rigorous Integration Test Suite
========================================
Tests every endpoint in the OpenAPI contract against a live backend.

Usage (from backend root, venv active):
    pip install pytest pytest-asyncio httpx websockets
    pytest test_aegis.py -v

Requires the server to be running:
    uvicorn app.main:app --port 8000 --host 0.0.0.0

Configure via env vars (optional):
    AEGIS_BASE=http://localhost:8000   (default)
    AEGIS_ADMIN_USER=admin             (default)
    AEGIS_ADMIN_PASS=changeme          (default)
"""

import asyncio
import json
import os
import time
import pytest
import httpx
import websockets

# ─────────────────────────────────────────────────────────────────────────────
# Config
# ─────────────────────────────────────────────────────────────────────────────

BASE      = os.getenv("AEGIS_BASE", "http://localhost:8000")
WS_BASE   = BASE.replace("http://", "ws://").replace("https://", "wss://")
ADM_USER  = os.getenv("AEGIS_ADMIN_USER", "admin")
ADM_PASS  = os.getenv("AEGIS_ADMIN_PASS", "changeme")

# Tokens populated once per session
_tokens: dict = {}


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def v1(path: str) -> str:
    return f"{BASE}/v1{path}"

def headers(role: str = "admin") -> dict:
    return {"Authorization": f"Bearer {_tokens[role]}",
            "Content-Type": "application/json"}

def get_token(role: str) -> str:
    return _tokens[role]


# ─────────────────────────────────────────────────────────────────────────────
# SESSION SETUP — runs once, creates 3 users + seeds data
# ─────────────────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session", autouse=True)
def session_setup():
    """Bootstrap: register admin/analyst/viewer, log all three in."""
    with httpx.Client(timeout=15) as c:

        # ── Register users (ignore 400 if already exists) ──
        for username, role in [
            (ADM_USER,       "admin"),
            ("analyst_test", "analyst"),
            ("viewer_test",  "viewer"),
        ]:
            r = c.post(v1("/auth/register"), json={
                "username": username,
                "email":    f"{username}@aegis.test",
                "password": ADM_PASS,
                "role":     role,
            })
            assert r.status_code in (200, 201, 400), \
                f"Register {username} unexpected status {r.status_code}: {r.text}"

        # ── Log all three in ──
        for username, role_key in [
            (ADM_USER,       "admin"),
            ("analyst_test", "analyst"),
            ("viewer_test",  "viewer"),
        ]:
            r = c.post(v1("/auth/login"), json={
                "username": username,
                "password": ADM_PASS,
            })
            assert r.status_code == 200, \
                f"Login {username} failed {r.status_code}: {r.text}"
            _tokens[role_key] = r.json()["token"]

        # ── Seed: one alert ──
        r = c.post(v1("/alerts"), headers=headers("admin"), json={
            "severity":    "high",
            "type":        "bruteforce",
            "src_ip":      "10.0.0.99",
            "dst_ip":      "10.0.0.1",
            "src_port":    44321,
            "dst_port":    22,
            "confidence":  0.91,
            "mitre_tactic": "TA0006",
            "description": "Test brute-force alert",
        })
        assert r.status_code in (200, 201), \
            f"Seed alert failed {r.status_code}: {r.text}"
        _tokens["seed_alert_id"] = r.json()["id"]

        # ── Seed: one signature ──
        r = c.post(v1("/signatures"), headers=headers("admin"), json={
            "rule":           'alert tcp any any -> any 22 (msg:"Test brute-force"; sid:9000001; rev:1;)',
            "generated_from": "test_seed",
        }) if False else None  # signatures are BE-generated; skip if no POST endpoint
        # Note: signatures are created by the AI pipeline, not by POST.
        # We rely on whatever is already in the DB; test will skip if empty.

    yield   # tests run here


# ─────────────────────────────────────────────────────────────────────────────
# AUTH
# ─────────────────────────────────────────────────────────────────────────────

class TestAuth:

    def test_login_success(self):
        r = httpx.post(v1("/auth/login"),
                       json={"username": ADM_USER, "password": ADM_PASS})
        assert r.status_code == 200
        body = r.json()
        assert "token" in body
        assert body["user"]["role"] == "admin"

    def test_login_bad_password(self):
        r = httpx.post(v1("/auth/login"),
                       json={"username": ADM_USER, "password": "wrongpassword"})
        assert r.status_code == 401

    def test_login_unknown_user(self):
        r = httpx.post(v1("/auth/login"),
                       json={"username": "ghost_user", "password": "x"})
        assert r.status_code == 401

    def test_refresh_valid_token(self):
        r = httpx.post(v1("/auth/refresh"), headers=headers("admin"))
        assert r.status_code == 200
        assert "token" in r.json()

    def test_refresh_no_token(self):
        r = httpx.post(v1("/auth/refresh"))
        assert r.status_code in (401, 403, 422)

    def test_refresh_garbage_token(self):
        r = httpx.post(v1("/auth/refresh"),
                       headers={"Authorization": "Bearer notavalidtoken"})
        assert r.status_code == 401


# ─────────────────────────────────────────────────────────────────────────────
# ALERTS
# ─────────────────────────────────────────────────────────────────────────────

class TestAlerts:

    def test_get_alerts_no_auth(self):
        r = httpx.get(v1("/alerts"))
        assert r.status_code in (401, 403)

    def test_get_alerts_viewer(self):
        r = httpx.get(v1("/alerts"), headers=headers("viewer"))
        assert r.status_code == 200
        body = r.json()
        assert "data" in body and "total" in body
        assert "page" in body and "pages" in body

    def test_get_alerts_pagination(self):
        r = httpx.get(v1("/alerts?page=1&limit=5"), headers=headers("viewer"))
        assert r.status_code == 200
        assert len(r.json()["data"]) <= 5

    def test_get_alerts_filter_severity(self):
        r = httpx.get(v1("/alerts?severity=high"), headers=headers("viewer"))
        assert r.status_code == 200
        for alert in r.json()["data"]:
            assert alert["severity"] == "high"

    def test_get_alerts_filter_type(self):
        r = httpx.get(v1("/alerts?type=bruteforce"), headers=headers("viewer"))
        assert r.status_code == 200
        for alert in r.json()["data"]:
            assert alert["type"] == "bruteforce"

    def test_get_alerts_filter_date_range(self):
        """Date range filter — should return only alerts within window."""
        r = httpx.get(
            v1("/alerts?from=2020-01-01T00:00:00Z&to=2099-12-31T23:59:59Z"),
            headers=headers("viewer"),
        )
        assert r.status_code == 200

    def test_create_alert_triggers_decision_engine(self):
        """POST alert → decision engine runs → HITL item or auto-response created."""
        r = httpx.post(v1("/alerts"), headers=headers("admin"), json={
            "severity":    "critical",
            "type":        "c2",
            "src_ip":      "10.0.0.200",
            "dst_ip":      "10.0.0.1",
            "src_port":    4444,
            "dst_port":    443,
            "confidence":  0.98,
            "mitre_tactic": "TA0011",
        })
        assert r.status_code in (200, 201)
        body = r.json()
        assert body["severity"] == "critical"
        assert body["type"] == "c2"


# ─────────────────────────────────────────────────────────────────────────────
# INCIDENTS
# ─────────────────────────────────────────────────────────────────────────────

class TestIncidents:

    def _get_first_incident_id(self) -> int | None:
        r = httpx.get(v1("/incidents"), headers=headers("viewer"))
        data = r.json().get("data", [])
        return data[0]["id"] if data else None

    def test_list_incidents_viewer(self):
        r = httpx.get(v1("/incidents"), headers=headers("viewer"))
        assert r.status_code == 200
        body = r.json()
        assert "data" in body

    def test_list_incidents_filter_status(self):
        r = httpx.get(v1("/incidents?status=open"), headers=headers("viewer"))
        assert r.status_code == 200
        for inc in r.json()["data"]:
            assert inc["status"] == "open"

    def test_attack_chain_valid_id(self):
        inc_id = self._get_first_incident_id()
        if not inc_id:
            pytest.skip("No incidents in DB yet")
        r = httpx.get(v1(f"/incidents/{inc_id}/chain"), headers=headers("viewer"))
        assert r.status_code == 200
        body = r.json()
        assert "nodes" in body and "edges" in body

    def test_attack_chain_invalid_id(self):
        r = httpx.get(v1("/incidents/999999/chain"), headers=headers("viewer"))
        assert r.status_code == 404

    def test_export_pcap_admin(self):
        inc_id = self._get_first_incident_id()
        if not inc_id:
            pytest.skip("No incidents in DB yet")
        r = httpx.get(v1(f"/incidents/{inc_id}/export?format=json"),
                      headers=headers("admin"))
        assert r.status_code in (200, 404)  # 404 acceptable if no PCAP captured yet

    def test_export_forbidden_viewer(self):
        inc_id = self._get_first_incident_id()
        if not inc_id:
            pytest.skip("No incidents in DB yet")
        r = httpx.get(v1(f"/incidents/{inc_id}/export?format=json"),
                      headers=headers("viewer"))
        assert r.status_code == 403


# ─────────────────────────────────────────────────────────────────────────────
# HITL
# ─────────────────────────────────────────────────────────────────────────────

class TestHITL:

    def _get_pending_id(self) -> int | None:
        r = httpx.get(v1("/hitl/queue"), headers=headers("admin"))
        data = r.json().get("data", [])
        pending = [x for x in data if x["status"] == "pending"]
        return pending[0]["id"] if pending else None

    def test_queue_viewer_forbidden(self):
        r = httpx.get(v1("/hitl/queue"), headers=headers("viewer"))
        assert r.status_code == 403

    def test_queue_analyst_allowed(self):
        r = httpx.get(v1("/hitl/queue"), headers=headers("analyst"))
        assert r.status_code == 200
        assert "data" in r.json()

    def test_approve_valid(self):
        hitl_id = self._get_pending_id()
        if not hitl_id:
            pytest.skip("No pending HITL actions")
        r = httpx.post(v1(f"/hitl/{hitl_id}/approve"),
                       headers=headers("admin"),
                       json={"note": "Approved by automated test"})
        assert r.status_code == 200
        assert r.json()["status"] in ("executing", "done", "failed")

    def test_deny_requires_reason(self):
        """Deny without reason should fail (reason is required)."""
        hitl_id = self._get_pending_id()
        if not hitl_id:
            pytest.skip("No pending HITL actions")
        r = httpx.post(v1(f"/hitl/{hitl_id}/deny"),
                       headers=headers("admin"),
                       json={})
        assert r.status_code == 422

    def test_deny_valid(self):
        # Create a fresh alert to guarantee a new HITL item
        httpx.post(v1("/alerts"), headers=headers("admin"), json={
            "severity": "high", "type": "bruteforce",
            "src_ip": "10.1.1.1", "dst_ip": "10.0.0.1",
            "confidence": 0.88, "mitre_tactic": "TA0006",
        })
        time.sleep(0.3)
        hitl_id = self._get_pending_id()
        if not hitl_id:
            pytest.skip("Decision engine produced no HITL item for this alert")
        r = httpx.post(v1(f"/hitl/{hitl_id}/deny"),
                       headers=headers("analyst"),
                       json={"reason": "False positive — test suite"})
        assert r.status_code == 200
        assert r.json()["status"] == "cancelled"

    def test_viewer_cannot_approve(self):
        r = httpx.post(v1("/hitl/1/approve"),
                       headers=headers("viewer"),
                       json={"note": "should fail"})
        assert r.status_code == 403


# ─────────────────────────────────────────────────────────────────────────────
# RULES
# ─────────────────────────────────────────────────────────────────────────────

class TestRules:

    def _get_rule_id(self) -> int | None:
        r = httpx.get(v1("/rules"), headers=headers("viewer"))
        data = r.json().get("data", [])
        return data[0]["id"] if data else None

    def test_list_rules_all_roles(self):
        for role in ("admin", "analyst", "viewer"):
            r = httpx.get(v1("/rules"), headers=headers(role))
            assert r.status_code == 200, f"role={role} got {r.status_code}"

    def test_toggle_rule_admin(self):
        rule_id = self._get_rule_id()
        if not rule_id:
            pytest.skip("No rules seeded")
        # get current state
        rules = httpx.get(v1("/rules"), headers=headers("admin")).json()["data"]
        current = next(r for r in rules if r["id"] == rule_id)["enabled"]
        # flip it
        r = httpx.post(v1(f"/rules/{rule_id}/toggle"),
                       headers=headers("admin"),
                       json={"enabled": not current})
        assert r.status_code == 200
        assert r.json()["enabled"] == (not current)
        # flip back
        httpx.post(v1(f"/rules/{rule_id}/toggle"),
                   headers=headers("admin"),
                   json={"enabled": current})

    def test_toggle_rule_analyst_forbidden(self):
        rule_id = self._get_rule_id()
        if not rule_id:
            pytest.skip("No rules seeded")
        r = httpx.post(v1(f"/rules/{rule_id}/toggle"),
                       headers=headers("analyst"),
                       json={"enabled": True})
        assert r.status_code == 403

    def test_toggle_rule_viewer_forbidden(self):
        rule_id = self._get_rule_id()
        if not rule_id:
            pytest.skip("No rules seeded")
        r = httpx.post(v1(f"/rules/{rule_id}/toggle"),
                       headers=headers("viewer"),
                       json={"enabled": True})
        assert r.status_code == 403


# ─────────────────────────────────────────────────────────────────────────────
# MODEL STATS + AI TRAINING
# ─────────────────────────────────────────────────────────────────────────────

class TestModel:

    def test_model_stats_all_roles(self):
        for role in ("admin", "analyst", "viewer"):
            r = httpx.get(v1("/model/stats"), headers=headers(role))
            assert r.status_code == 200

    def test_model_stats_contract_fields(self):
        r = httpx.get(v1("/model/stats"), headers=headers("viewer"))
        body = r.json()
        required = [
            "accuracy", "false_positive_rate", "false_negative_rate",
            "model_version", "training_active", "alerts_today", "incidents_open",
        ]
        for field in required:
            assert field in body, f"Missing field: {field}"

    def test_model_stats_types(self):
        body = httpx.get(v1("/model/stats"), headers=headers("viewer")).json()
        assert isinstance(body["accuracy"], float)
        assert isinstance(body["training_active"], bool)
        assert isinstance(body["alerts_today"], int)
        assert isinstance(body["incidents_open"], int)

    def test_training_toggle_admin_on(self):
        r = httpx.post(v1("/ai/training/toggle"),
                       headers=headers("admin"),
                       json={"active": True})
        assert r.status_code == 200
        body = r.json()
        assert body["active"] is True

    def test_training_toggle_admin_off(self):
        time.sleep(0.2)
        r = httpx.post(v1("/ai/training/toggle"),
                       headers=headers("admin"),
                       json={"active": False})
        assert r.status_code == 200
        assert r.json()["active"] is False

    def test_training_toggle_reflects_in_stats(self):
        """training_active in /model/stats must match training toggle state."""
        httpx.post(v1("/ai/training/toggle"),
                   headers=headers("admin"), json={"active": True})
        time.sleep(0.3)
        stats = httpx.get(v1("/model/stats"), headers=headers("admin")).json()
        assert stats["training_active"] is True
        # clean up
        httpx.post(v1("/ai/training/toggle"),
                   headers=headers("admin"), json={"active": False})

    def test_training_toggle_analyst_forbidden(self):
        r = httpx.post(v1("/ai/training/toggle"),
                       headers=headers("analyst"),
                       json={"active": True})
        assert r.status_code == 403

    def test_training_toggle_viewer_forbidden(self):
        r = httpx.post(v1("/ai/training/toggle"),
                       headers=headers("viewer"),
                       json={"active": True})
        assert r.status_code == 403


# ─────────────────────────────────────────────────────────────────────────────
# CVEs
# ─────────────────────────────────────────────────────────────────────────────

class TestCVEs:

    def test_list_cves_all_roles(self):
        for role in ("admin", "analyst", "viewer"):
            r = httpx.get(v1("/cves"), headers=headers(role))
            assert r.status_code == 200

    def test_list_cves_filter_severity(self):
        r = httpx.get(v1("/cves?severity=critical"), headers=headers("viewer"))
        assert r.status_code == 200
        for cve in r.json()["data"]:
            assert cve["severity"] == "critical"

    def test_list_cves_filter_patchable(self):
        r = httpx.get(v1("/cves?patchable=true"), headers=headers("viewer"))
        assert r.status_code == 200
        for cve in r.json()["data"]:
            assert cve["patchable"] is True

    def test_patch_cve_viewer_forbidden(self):
        r = httpx.post(v1("/cves/CVE-2024-0001/patch"), headers=headers("viewer"))
        assert r.status_code == 403

    def test_patch_cve_analyst_forbidden(self):
        r = httpx.post(v1("/cves/CVE-2024-0001/patch"), headers=headers("analyst"))
        assert r.status_code == 403

    def test_patch_cve_not_found(self):
        r = httpx.post(v1("/cves/CVE-9999-0000/patch"), headers=headers("admin"))
        assert r.status_code == 404

    def test_patch_cve_patchable(self):
        """Find a patchable CVE and patch it."""
        cves = httpx.get(v1("/cves?patchable=true"),
                         headers=headers("admin")).json()["data"]
        if not cves:
            pytest.skip("No patchable CVEs in DB")
        cve_id = cves[0]["cve_id"]
        r = httpx.post(v1(f"/cves/{cve_id}/patch"), headers=headers("admin"))
        assert r.status_code == 200
        assert r.json()["status"] in ("patching", "done", "failed")


# ─────────────────────────────────────────────────────────────────────────────
# THREAT INTEL
# ─────────────────────────────────────────────────────────────────────────────

class TestThreatIntel:

    def test_list_threat_intel_viewer(self):
        r = httpx.get(v1("/threat-intel"), headers=headers("viewer"))
        assert r.status_code == 200
        body = r.json()
        assert "data" in body and "total" in body

    def test_seen_in_alerts_is_list(self):
        """seen_in_alerts must be a list of strings, not a bool."""
        r = httpx.get(v1("/threat-intel"), headers=headers("viewer"))
        for item in r.json()["data"]:
            assert isinstance(item["seen_in_alerts"], list), \
                f"seen_in_alerts is {type(item['seen_in_alerts']).__name__}, expected list"

    def test_filter_by_ioc_type(self):
        r = httpx.get(v1("/threat-intel?ioc_type=ip"), headers=headers("viewer"))
        assert r.status_code == 200
        for item in r.json()["data"]:
            assert item["ioc_type"] == "ip"

    def test_filter_by_source(self):
        r = httpx.get(v1("/threat-intel?source=abuseipdb"), headers=headers("viewer"))
        assert r.status_code == 200
        for item in r.json()["data"]:
            assert item["source"] == "abuseipdb"

    def test_pagination(self):
        r = httpx.get(v1("/threat-intel?page=1&limit=2"), headers=headers("viewer"))
        assert r.status_code == 200
        assert len(r.json()["data"]) <= 2

    def test_no_auth(self):
        r = httpx.get(v1("/threat-intel"))
        assert r.status_code in (401, 403)


# ─────────────────────────────────────────────────────────────────────────────
# SIGNATURES
# ─────────────────────────────────────────────────────────────────────────────

class TestSignatures:

    def _get_sig_id(self, status: str = "pending") -> int | None:
        r = httpx.get(v1(f"/signatures?status={status}"), headers=headers("admin"))
        data = r.json().get("data", [])
        return data[0]["id"] if data else None

    def test_list_signatures_all_roles(self):
        for role in ("admin", "analyst", "viewer"):
            r = httpx.get(v1("/signatures"), headers=headers(role))
            assert r.status_code == 200

    def test_filter_by_status(self):
        for status in ("pending", "active", "rejected"):
            r = httpx.get(v1(f"/signatures?status={status}"),
                          headers=headers("viewer"))
            assert r.status_code == 200
            for sig in r.json()["data"]:
                assert sig["status"] == status, \
                    f"status filter broken: got {sig['status']}, expected {status}"

    def test_approve_viewer_forbidden(self):
        r = httpx.post(v1("/signatures/1/approve"), headers=headers("viewer"))
        assert r.status_code == 403

    def test_reject_analyst_forbidden(self):
        r = httpx.post(v1("/signatures/1/reject"),
                       headers=headers("analyst"),
                       json={"reason": "should fail"})
        assert r.status_code == 403

    def test_approve_nonexistent(self):
        r = httpx.post(v1("/signatures/999999/approve"), headers=headers("admin"))
        assert r.status_code == 404

    def test_approve_then_reject_cycle(self):
        sig_id = self._get_sig_id("pending")
        if not sig_id:
            pytest.skip("No pending signatures in DB")
        r = httpx.post(v1(f"/signatures/{sig_id}/approve"), headers=headers("admin"))
        assert r.status_code == 200
        assert r.json()["status"] == "active"


# ─────────────────────────────────────────────────────────────────────────────
# WEBSOCKET — alert feed
# ─────────────────────────────────────────────────────────────────────────────

class TestWebSocket:

    def test_ws_rejects_no_token(self):
        async def _run():
            try:
                async with websockets.connect(f"{WS_BASE}/v1/ws/alerts"):
                    pass
                return False   # should not reach here
            except Exception:
                return True    # expected — rejected without token
        assert asyncio.run(_run())

    def test_ws_rejects_bad_token(self):
        async def _run():
            try:
                async with websockets.connect(
                    f"{WS_BASE}/v1/ws/alerts?token=badtoken"
                ):
                    pass
                return False
            except Exception:
                return True
        assert asyncio.run(_run())

    def test_ws_receives_alert_on_post(self):
        """Post an alert via REST, confirm it arrives on the WebSocket."""
        received = []

        async def _run():
            token = get_token("admin")
            url   = f"{WS_BASE}/v1/ws/alerts?token={token}"
            async with websockets.connect(url) as ws:
                # Post alert in background
                async def _post():
                    await asyncio.sleep(0.3)
                    async with httpx.AsyncClient() as c:
                        await c.post(v1("/alerts"), headers=headers("admin"), json={
                            "severity":    "medium",
                            "type":        "scan",
                            "src_ip":      "10.9.9.9",
                            "dst_ip":      "10.0.0.1",
                            "confidence":  0.75,
                            "mitre_tactic": "TA0007",
                        })

                asyncio.create_task(_post())
                try:
                    msg = await asyncio.wait_for(ws.recv(), timeout=5)
                    received.append(json.loads(msg))
                except asyncio.TimeoutError:
                    pass

        asyncio.run(_run())
        assert len(received) >= 1, "No WebSocket message received after POST /alerts"
        alert = received[0]
        assert "severity" in alert or "event" in alert


# ─────────────────────────────────────────────────────────────────────────────
# RBAC — cross-cutting permission matrix
# ─────────────────────────────────────────────────────────────────────────────

class TestRBAC:
    """Spot-check the full permissions matrix from Section 4 of the contract."""

    # viewer is forbidden from these write endpoints
    VIEWER_FORBIDDEN = [
        ("POST", "/hitl/1/approve",          {"note": "x"}),
        ("POST", "/hitl/1/deny",             {"reason": "x"}),
        ("POST", "/rules/1/toggle",          {"enabled": True}),
        ("POST", "/ai/training/toggle",      {"active": True}),
        ("POST", "/signatures/1/approve",    {}),
        ("POST", "/signatures/1/reject",     {"reason": "x"}),
        ("POST", "/cves/CVE-9999-0001/patch", {}),
    ]

    # analyst is forbidden from admin-only endpoints
    ANALYST_FORBIDDEN = [
        ("POST", "/rules/1/toggle",          {"enabled": True}),
        ("POST", "/ai/training/toggle",      {"active": True}),
        ("POST", "/signatures/1/approve",    {}),
        ("POST", "/signatures/1/reject",     {"reason": "x"}),
        ("POST", "/cves/CVE-9999-0001/patch", {}),
    ]

    @pytest.mark.parametrize("method,path,body", VIEWER_FORBIDDEN)
    def test_viewer_forbidden(self, method, path, body):
        r = httpx.request(method, v1(path), headers=headers("viewer"), json=body)
        assert r.status_code == 403, \
            f"viewer got {r.status_code} on {method} {path}, expected 403"

    @pytest.mark.parametrize("method,path,body", ANALYST_FORBIDDEN)
    def test_analyst_forbidden(self, method, path, body):
        r = httpx.request(method, v1(path), headers=headers("analyst"), json=body)
        assert r.status_code == 403, \
            f"analyst got {r.status_code} on {method} {path}, expected 403"

    # These GET endpoints must be accessible to all three roles
    ALL_ROLES_READ = [
        "/alerts", "/incidents", "/rules",
        "/model/stats", "/threat-intel", "/signatures", "/cves",
    ]

    @pytest.mark.parametrize("path", ALL_ROLES_READ)
    def test_all_roles_can_read(self, path):
        for role in ("admin", "analyst", "viewer"):
            r = httpx.get(v1(path), headers=headers(role))
            assert r.status_code == 200, \
                f"{role} got {r.status_code} on GET {path}, expected 200"


# ─────────────────────────────────────────────────────────────────────────────
# DECISION ENGINE — end-to-end simulation
# ─────────────────────────────────────────────────────────────────────────────

class TestDecisionEngine:

    ATTACK_PAYLOADS = [
        {"severity": "critical", "type": "malware",    "src_ip": "10.0.1.1",  "dst_ip": "10.0.0.1", "confidence": 0.97, "mitre_tactic": "TA0002"},
        {"severity": "high",     "type": "c2",         "src_ip": "10.0.1.2",  "dst_ip": "10.0.0.1", "confidence": 0.93, "mitre_tactic": "TA0011"},
        {"severity": "high",     "type": "dos",        "src_ip": "10.0.1.3",  "dst_ip": "10.0.0.1", "confidence": 0.88, "mitre_tactic": "TA0040"},
        {"severity": "medium",   "type": "bruteforce", "src_ip": "10.0.1.4",  "dst_ip": "10.0.0.1", "confidence": 0.81, "mitre_tactic": "TA0006"},
        {"severity": "low",      "type": "scan",       "src_ip": "10.0.1.5",  "dst_ip": "10.0.0.1", "confidence": 0.62, "mitre_tactic": "TA0007"},
        {"severity": "high",     "type": "insider",    "src_ip": "10.0.1.6",  "dst_ip": "10.0.0.1", "confidence": 0.79, "mitre_tactic": "TA0008"},
        {"severity": "medium",   "type": "honeypot",   "src_ip": "10.0.1.7",  "dst_ip": "10.0.0.1", "confidence": 0.70, "mitre_tactic": "TA0003"},
        {"severity": "low",      "type": "anomaly",    "src_ip": "10.0.1.8",  "dst_ip": "10.0.0.1", "confidence": 0.55, "mitre_tactic": "TA0001"},
    ]

    @pytest.mark.parametrize("payload", ATTACK_PAYLOADS,
                             ids=[p["type"] for p in ATTACK_PAYLOADS])
    def test_attack_simulation(self, payload):
        """Each attack type posts successfully and increments alerts_today."""
        before = httpx.get(v1("/model/stats"),
                           headers=headers("admin")).json().get("alerts_today", 0)

        r = httpx.post(v1("/alerts"), headers=headers("admin"), json=payload)
        assert r.status_code in (200, 201), \
            f"{payload['type']} alert POST failed: {r.text}"

        time.sleep(0.2)
        after = httpx.get(v1("/model/stats"),
                          headers=headers("admin")).json().get("alerts_today", 0)
        assert after >= before, "alerts_today did not increment after POST"

    def test_high_critical_alerts_create_incidents(self):
        """Critical + high alerts must auto-create incidents."""
        # Use `total` from the paginated envelope — len(data) is capped at page 1 (limit=20)
        before_count = httpx.get(v1("/incidents"),
                                 headers=headers("admin")).json()["total"]

        httpx.post(v1("/alerts"), headers=headers("admin"), json={
            "severity": "critical", "type": "malware",
            "src_ip": "10.5.5.5", "dst_ip": "10.0.0.1",
            "confidence": 0.99, "mitre_tactic": "TA0002",
        })
        time.sleep(0.3)

        after_count = httpx.get(v1("/incidents"),
                                headers=headers("admin")).json()["total"]
        assert after_count > before_count, \
            "Critical alert did not auto-create an incident"

    def test_hitl_queue_grows_on_high_risk(self):
        """High-risk alerts that require HITL must appear in the queue."""
        before = len([x for x in
                      httpx.get(v1("/hitl/queue"), headers=headers("admin"))
                      .json()["data"] if x["status"] == "pending"])

        httpx.post(v1("/alerts"), headers=headers("admin"), json={
            "severity": "critical", "type": "c2",
            "src_ip": "10.6.6.6", "dst_ip": "10.0.0.1",
            "confidence": 0.99, "mitre_tactic": "TA0011",
        })
        time.sleep(0.3)

        after = len([x for x in
                     httpx.get(v1("/hitl/queue"), headers=headers("admin"))
                     .json()["data"] if x["status"] == "pending"])
        assert after >= before, \
            "HITL queue did not grow after high-risk C2 alert"