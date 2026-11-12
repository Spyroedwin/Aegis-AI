from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.signature import Signature

SIGNATURE_TEMPLATES = {
    "brute_force": 'alert tcp any any -> $HOME_NET {port} (msg:"AI Generated - Brute Force on port {port}"; flow:to_server; threshold: type both, track by_src, count 5, seconds 60; sid:{sid}; rev:1;)',
    "port_scan":   'alert tcp any any -> $HOME_NET any (msg:"AI Generated - Port Scan Detected"; flags:S; threshold: type both, track by_src, count 20, seconds 10; sid:{sid}; rev:1;)',
    "dos":         'alert tcp any any -> $HOME_NET 80 (msg:"AI Generated - DoS Attack Detected"; flags:S; threshold: type both, track by_src, count 100, seconds 5; sid:{sid}; rev:1;)',
    "c2":          'alert tcp $HOME_NET any -> any {port} (msg:"AI Generated - C2 Beacon Detected"; flow:to_server; threshold: type both, track by_src, count 3, seconds 300; sid:{sid}; rev:1;)',
    "malware":     'alert tcp any any -> $HOME_NET 445 (msg:"AI Generated - Malware Traffic Detected"; content:"|00 00 00 00|"; sid:{sid}; rev:1;)',
}
SID_BASE = 9000000  # local SID range; sid = base + DB id, so restarts never collide


async def generate_signature(attack_type: str, dst_port: int, db: AsyncSession):
    template = SIGNATURE_TEMPLATES.get(attack_type)
    if not template:
        return None
    tag = f"template:{attack_type}:{dst_port or 80}"
    dup = await db.execute(select(Signature).where(
        Signature.generated_from == tag, Signature.status.in_(["pending", "active"])))
    if dup.scalars().first():
        return None
    sig = Signature(rule="pending", status="pending", generated_from=tag, origin="template", version=1)
    db.add(sig)
    await db.flush()
    sig.sid = SID_BASE + sig.id
    sig.rule = template.format(port=dst_port or 80, sid=sig.sid)
    from app.services.sig_rules import rule_fingerprint
    sig.rule_sha256 = rule_fingerprint(sig.rule)
    await db.commit()
    await db.refresh(sig)
    return sig
