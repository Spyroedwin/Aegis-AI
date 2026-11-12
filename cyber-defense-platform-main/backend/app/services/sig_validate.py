"""Pre-deployment validation: lint -> Suricata syntax -> replay on source evidence, held-out
positives and a benign corpus. Fails closed: missing Suricata, missing benign corpus or missing
positive replay material all mean 'not validated'."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.signature import Signature
from app.services import evidence as ev
from app.services import sig_rules as R


def _pcaps(sub: str) -> list[Path]:
    d = Path(settings.SIG_CORPUS_DIR) / sub
    return sorted(d.glob("*.pcap")) if d.is_dir() else []


def attack_type_of(sig: Signature) -> str | None:
    tag = sig.generated_from or ""
    m = tag.split(":")
    if tag.startswith("template:") and len(m) >= 2:
        return m[1]
    if sig.provenance:
        try:
            return json.loads(sig.provenance).get("evidence_summary", {}).get("attack_type")
        except ValueError:
            return None
    return None


async def validate_signature(db: AsyncSession, sig: Signature) -> dict:
    report: dict = {"checked_at": datetime.now(timezone.utc).isoformat(), "rule_fingerprint": R.rule_fingerprint(sig.rule),
                    "passed": False, "failures": [], "notes": []}
    fail = report["failures"].append

    try:                                           # 1. static policy
        report["lint"] = R.lint_rule(sig.rule)
    except R.RuleLintError as e:
        fail(f"lint: {e}")
        return await _save(db, sig, report)

    if not R.suricata_available():                 # fail closed
        fail("suricata binary not found - candidate cannot be validated")
        return await _save(db, sig, report)

    syn = R.suricata_test(sig.rule)                # 2. engine syntax
    report["syntax"] = {k: syn[k] for k in ("ok", "rules_loaded", "rules_failed", "errors")}
    if not syn["ok"]:
        fail("suricata rejected the rule: " + "; ".join(syn["errors"] or [syn["output_tail"][-160:]]))
        return await _save(db, sig, report)

    sid = sig.sid
    times, pkts = [], 0
    # 3. replay on the evidence the rule was derived from (fidelity)
    src_items = await ev.list_evidence(db, sig.incident_id) if sig.incident_id else []
    src = []
    for it in src_items:
        if not ev.verify_item(it):
            report["notes"].append(f"evidence {it.sha256[:12]} failed integrity check and was skipped")
            continue
        r = R.suricata_replay(sig.rule, Path(it.path), sid)
        src.append({"sha256": it.sha256, "detected": r["alerts"] > 0, "alerts": r["alerts"], "seconds": r["seconds"]})
        times.append((r["seconds"], r["packets"] or 0))
    report["fidelity"] = {"pcaps": src, "all_detected": bool(src) and all(x["detected"] for x in src)}
    if src and not report["fidelity"]["all_detected"]:
        fail("rule does not fire on the evidence it was derived from")

    # 4. held-out positives (generalisation)
    atype = attack_type_of(sig)
    held = _pcaps(f"positive/{atype}") if atype else []
    det = []
    for f in held:
        r = R.suricata_replay(sig.rule, f, sid)
        det.append({"pcap": f.name, "sha256": R.sha256_file(f), "detected": r["alerts"] > 0})
        times.append((r["seconds"], r["packets"] or 0))
    recall = (sum(d["detected"] for d in det) / len(det)) if det else None
    report["heldout"] = {"n": len(det), "recall": recall, "required": settings.SIG_MIN_RECALL, "pcaps": det}
    if det and recall < settings.SIG_MIN_RECALL:
        fail(f"held-out recall {recall:.2f} below required {settings.SIG_MIN_RECALL}")
    report["generalisation_tested"] = bool(det)
    if not src and not det:
        fail("no positive replay material: need source evidence or app/corpus/positive/<attack_type>/*.pcap")
    if src and not det:
        report["notes"].append("no held-out positives in corpus: generalisation to unseen variants is UNTESTED")

    # 5. benign corpus (false positives)
    ben, total_fp = [], 0
    benign = _pcaps("benign")
    for f in benign:
        r = R.suricata_replay(sig.rule, f, sid)
        ben.append({"pcap": f.name, "sha256": R.sha256_file(f), "alerts": r["alerts"]})
        total_fp += r["alerts"]
        times.append((r["seconds"], r["packets"] or 0))
    report["benign"] = {"n": len(ben), "alerts": total_fp, "max_allowed": settings.SIG_MAX_BENIGN_ALERTS, "pcaps": ben}
    if not benign:
        fail("no benign corpus (app/corpus/benign/*.pcap): false-positive behaviour cannot be measured")
    elif total_fp > settings.SIG_MAX_BENIGN_ALERTS:
        fail(f"{total_fp} alert(s) on benign traffic (max {settings.SIG_MAX_BENIGN_ALERTS})")

    secs = sum(t for t, _ in times)
    n = sum(p for _, p in times)
    report["performance"] = {"replays": len(times), "total_seconds": round(secs, 3),
                             "packets": n, "avg_seconds_per_replay": round(secs / len(times), 3) if times else None}
    report["passed"] = not report["failures"]
    return await _save(db, sig, report)


async def _save(db: AsyncSession, sig: Signature, report: dict) -> dict:
    sig.validation = json.dumps(report)
    prov = json.loads(sig.provenance) if sig.provenance else {}
    prov["validation"] = {"at": report["checked_at"], "passed": report["passed"], "failures": report["failures"],
                          "benign_corpus": [p["sha256"] for p in report.get("benign", {}).get("pcaps", [])],
                          "heldout_corpus": [p["sha256"] for p in report.get("heldout", {}).get("pcaps", [])]}
    sig.provenance = json.dumps(prov)
    if sig.status in ("pending", "validation_failed"):
        sig.status = "pending" if report["passed"] else "validation_failed"
    await db.commit()
    return report
