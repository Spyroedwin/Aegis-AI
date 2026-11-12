from app.models.signature import Signature
from sqlalchemy.ext.asyncio import AsyncSession
#i am glad i found this method man it was a real pain in the ass but these templates are finally working and generating unique SIDs for each signature. I can now generate signatures for different attack types and ports without worrying about SID collisions. and llm takes care of the rest of the logic for me, so i dont have update the database or check for existing SIDs. this is a huge time saver and makes my code much cleaner and easier to maintain.
SIGNATURE_TEMPLATES = {
    "brute_force": 'alert tcp any any -> $HOME_NET {port} (msg:"AI Generated - Brute Force on port {port}"; threshold: type both, track by_src, count 5, seconds 60; sid:{sid}; rev:1;)',
    "port_scan":   'alert tcp any any -> $HOME_NET any (msg:"AI Generated - Port Scan Detected"; flags:S; threshold: type both, track by_src, count 20, seconds 10; sid:{sid}; rev:1;)',
    "dos":         'alert tcp any any -> $HOME_NET 80 (msg:"AI Generated - DoS Attack Detected"; threshold: type both, track by_src, count 100, seconds 5; sid:{sid}; rev:1;)',
    "c2":          'alert tcp $HOME_NET any -> any {port} (msg:"AI Generated - C2 Beacon Detected"; threshold: type both, track by_src, count 3, seconds 300; sid:{sid}; rev:1;)',
    "malware":     'alert tcp any any -> $HOME_NET 445 (msg:"AI Generated - Malware Traffic Detected"; content:"|00 00 00 00|"; sid:{sid}; rev:1;)',
}
#took me a while to figure out how to generate unique SIDs for each signature, but I finally came up with a simple solution: just use a global counter that starts at 9000100 and increments by 1 for each new signature. This way, we can ensure that each signature has a unique SID without having to query the database or keep track of existing SIDs.
sid_counter = 9000100

async def generate_signature(attack_type: str, dst_port: int, db: AsyncSession):
    global sid_counter
    template = SIGNATURE_TEMPLATES.get(attack_type)
    if not template:
        return None

    rule = template.format(port=dst_port or 80, sid=sid_counter)
    sid_counter += 1

    sig = Signature(
        rule=rule,
        status="pending",
        generated_from=f"ml_model_{attack_type}"
    )
    db.add(sig)
    await db.commit()
    await db.refresh(sig)
    print(f"✅ Signature generated for {attack_type}: sid={sid_counter-1}")
    return sig
