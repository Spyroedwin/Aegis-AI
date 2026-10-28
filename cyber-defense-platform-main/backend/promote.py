import asyncio
from app.db.database import AsyncSessionLocal
from app.models.user import User
from sqlalchemy import update

async def promote():
    async with AsyncSessionLocal() as db:
        await db.execute(update(User).where(User.username == "Test1").values(role="admin"))
        await db.commit()
        print("✅ Test1 promoted to admin")

asyncio.run(promote())