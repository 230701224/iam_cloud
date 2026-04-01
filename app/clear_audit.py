import asyncio
from app.database import AsyncSessionLocal
from app.models.audit_log import AuditLog
from sqlalchemy import delete

async def clear():
    async with AsyncSessionLocal() as db:
        await db.execute(delete(AuditLog))
        await db.commit()
        print('Audit log cleared')

asyncio.run(clear())