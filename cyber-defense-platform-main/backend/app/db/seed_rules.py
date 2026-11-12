import asyncio
from app.db.database import AsyncSessionLocal
from app.models.rule import Rule

RULES = [
    {"name": "Block Port Scan",       "trigger_type": "port_scan",   "action": "block_ip",         "enabled": True,  "require_hitl": False, "auto_generated": False},
    {"name": "Block Brute Force",     "trigger_type": "brute_force", "action": "block_ip",         "enabled": True,  "require_hitl": True,  "auto_generated": False},
    {"name": "Rate Limit DoS",        "trigger_type": "dos",         "action": "rate_limit",       "enabled": True,  "require_hitl": True,  "auto_generated": False},
    {"name": "Isolate C2 Beacon",     "trigger_type": "c2",          "action": "isolate_host",     "enabled": True,  "require_hitl": True,  "auto_generated": False},
    {"name": "Isolate Malware Host",  "trigger_type": "malware",     "action": "isolate_host",     "enabled": True,  "require_hitl": True,  "auto_generated": False},
    {"name": "Alert Insider Threat",  "trigger_type": "insider",     "action": "alert_only",       "enabled": True,  "require_hitl": True,  "auto_generated": False},
    {"name": "Redirect to Honeypot",  "trigger_type": "honeypot",    "action": "honeypot_redirect","enabled": True,  "require_hitl": False, "auto_generated": False},
    {"name": "Flag Anomaly",          "trigger_type": "anomaly",     "action": "alert_only",       "enabled": False, "require_hitl": False, "auto_generated": False},
]

async def seed():
    async with AsyncSessionLocal() as db:
        for r in RULES:
            db.add(Rule(**r))
        await db.commit()
        print(f"✅ Seeded {len(RULES)} rules")

asyncio.run(seed())
#only this file is important in those whole folder mainly atleast