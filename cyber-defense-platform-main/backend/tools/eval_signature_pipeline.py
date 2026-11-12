"""Reproducible comparison of rule-generation strategies (audit work package P6).

Leave-one-out over app/corpus/positive/<attack_type>/*.pcap: derive a rule from ONE capture, then
measure it on the OTHER captures of the same attack type (held-out recall) and on app/corpus/benign
(false positives), using real Suricata replay.

Methods
  template      fixed per-attack-type template (the pre-audit behaviour)
  evidence      rule derived from the capture's observed payload/rate, NO validation gate
  evidence+gate the same rules after lint + Suricata syntax + fidelity + benign-FP gate

    python tools/eval_signature_pipeline.py [--json out.json]

The bundled corpus is synthetic lab traffic: the numbers show the harness works and how the gate
behaves, NOT real-world performance. Run it on real captures for evidence you can publish.
"""
import argparse
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.core.config import settings                      # noqa: E402
from app.services import pcap as P                         # noqa: E402
from app.services import sig_rules as R                    # noqa: E402
from app.services.sig_generate import _from_packets        # noqa: E402
from app.services.signature_generator import SIGNATURE_TEMPLATES   # noqa: E402

SID = 9_000_001


def episode(pcap: Path):
    src, ports = Counter(), Counter()
    for pk in P.read_packets(pcap):
        d = P.dissect(pk)
        if d and d.dport:
            src[d.src] += 1
            ports[d.dport] += 1
    return src.most_common(1)[0][0], ports.most_common(1)[0][0]


def measure(rule: str, held: list[Path], benign: list[Path]) -> dict:
    hit, fp, secs = 0, 0, []
    for f in held:
        r = R.suricata_replay(rule, f, SID); hit += r["alerts"] > 0; secs.append(r["seconds"])
    for f in benign:
        r = R.suricata_replay(rule, f, SID); fp += r["alerts"]; secs.append(r["seconds"])
    return {"heldout_recall": hit / len(held) if held else None, "benign_alerts": fp,
            "mean_replay_s": statistics.mean(secs) if secs else None}


def passes_gate(rule: str, source: Path, benign: list[Path]) -> bool:
    try:
        R.lint_rule(rule)
    except R.RuleLintError:
        return False
    if not R.suricata_test(rule)["ok"] or R.suricata_replay(rule, source, SID)["alerts"] == 0:
        return False
    return sum(R.suricata_replay(rule, f, SID)["alerts"] for f in benign) <= settings.SIG_MAX_BENIGN_ALERTS


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--json")
    args = ap.parse_args()
    root = Path(settings.SIG_CORPUS_DIR)
    benign = sorted((root / "benign").glob("*.pcap"))
    rows = []
    for tdir in sorted((root / "positive").iterdir()):
        caps = sorted(tdir.glob("*.pcap"))
        if len(caps) < 2:
            continue
        atype = tdir.name
        for i, src_cap in enumerate(caps):
            held = [c for j, c in enumerate(caps) if j != i]
            src_ip, port = episode(src_cap)
            variants = {"evidence": [c.rule for c in _from_packets([src_cap], src_ip, port, atype, 0)]}
            tpl = SIGNATURE_TEMPLATES.get(atype)
            variants["template"] = [R.with_ids(tpl.format(port=port, sid=SID), SID, 1)] if tpl else []
            for method, rules in variants.items():
                for rule in rules:
                    rule = R.with_ids(rule, SID, 1)
                    m = measure(rule, held, benign)
                    rows.append({"attack_type": atype, "source": src_cap.name, "method": method, **m})
                    if method == "evidence":
                        gate = passes_gate(rule, src_cap, benign)
                        rows.append({"attack_type": atype, "source": src_cap.name, "method": "evidence+gate",
                                     "deployed": gate, **m})
    summary = {}
    for method in ("template", "evidence", "evidence+gate"):
        rs = [r for r in rows if r["method"] == method and (method != "evidence+gate" or r.get("deployed"))]
        allr = [r for r in rows if r["method"] == method]
        rec = [r["heldout_recall"] for r in rs if r["heldout_recall"] is not None]
        summary[method] = {"rules": len(allr), "deployed": len(rs), "mean_heldout_recall": round(statistics.mean(rec), 3) if rec else None,
                           "total_benign_alerts_of_deployed": sum(r["benign_alerts"] for r in rs)}
    out = {"corpus": {"benign_pcaps": len(benign), "note": "synthetic lab corpus unless replaced"},
           "suricata": R.suricata_available(), "summary": summary, "rows": rows}
    print(json.dumps(summary, indent=2))
    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    t0 = time.time(); main(); print(f"done in {time.time() - t0:.1f}s")
