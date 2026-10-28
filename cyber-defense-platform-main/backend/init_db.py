import asyncio
from app.db.database import engine, Base
from app.models.user import User
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.hitl import HITLAction
from app.models.rule import Rule
from app.models.cve import CVE
from app.models.signature import Signature
from app.models.master_config import MasterConfig

async def init():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    print("✅ All tables created successfully")

asyncio.run(init())