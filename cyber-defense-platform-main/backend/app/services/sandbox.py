"""Optional malware-sandbox client for a Cuckoo 2.x / CAPEv2-style REST API.

Disabled unless CUCKOO_URL is set. Samples are hashed before submission, never executed on the
API host, and the sandbox itself must live on an isolated VM network (see deploy notes)."""
from __future__ import annotations

import hashlib

import httpx

from app.core.config import settings


class SandboxDisabled(RuntimeError):
    pass


def _client() -> httpx.AsyncClient:
    if not settings.CUCKOO_URL:
        raise SandboxDisabled("sandbox disabled: set CUCKOO_URL")
    headers = {"Authorization": f"Bearer {settings.CUCKOO_TOKEN}"} if settings.CUCKOO_TOKEN else {}
    return httpx.AsyncClient(base_url=settings.CUCKOO_URL.rstrip("/"), headers=headers, timeout=60)


async def submit_file(name: str, data: bytes) -> dict:
    sha = hashlib.sha256(data).hexdigest()
    async with _client() as c:
        r = await c.post("/tasks/create/file", files={"file": (name, data)})
        r.raise_for_status()
    body = r.json()
    task_id = body.get("task_id") or (body.get("data") or {}).get("task_ids", [None])[0] or body.get("task_ids", [None])[0]
    return {"task_id": task_id, "sha256": sha, "size_bytes": len(data), "raw": body}


async def task_status(task_id: int) -> dict:
    async with _client() as c:
        r = await c.get(f"/tasks/view/{task_id}")
        r.raise_for_status()
    t = r.json().get("task") or r.json().get("data") or r.json()
    return {"task_id": task_id, "status": t.get("status"), "completed_on": t.get("completed_on")}


async def fetch_report(task_id: int) -> dict:
    async with _client() as c:
        r = await c.get(f"/tasks/report/{task_id}/json")
        r.raise_for_status()
    return r.json()


def extract_iocs(report: dict) -> dict:
    """Pull network/file IOCs and behavioural signatures out of a sandbox report."""
    net = report.get("network") or {}
    hosts = sorted({(h.get("ip") if isinstance(h, dict) else h) for h in net.get("hosts", []) if h} - {None})
    domains = sorted({d.get("domain") for d in net.get("domains", []) if isinstance(d, dict) and d.get("domain")})
    urls = sorted({h.get("uri") or h.get("url") for h in net.get("http", []) if isinstance(h, dict) and (h.get("uri") or h.get("url"))})
    dropped = [{"name": d.get("name"), "sha256": d.get("sha256"), "size": d.get("size")}
               for d in report.get("dropped", []) if isinstance(d, dict) and d.get("sha256")]
    sigs = [{"name": s.get("name") or s.get("description"), "severity": s.get("severity")}
            for s in report.get("signatures", []) if isinstance(s, dict)]
    info = report.get("info") or {}
    target = (report.get("target") or {}).get("file") or {}
    return {"score": info.get("score"), "sample_sha256": target.get("sha256"), "hosts": hosts, "domains": domains,
            "urls": urls, "dropped_files": dropped, "signatures": sigs,
            "counts": {"hosts": len(hosts), "domains": len(domains), "urls": len(urls), "dropped": len(dropped)}}
