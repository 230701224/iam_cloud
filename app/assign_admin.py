import asyncio
from app.database import AsyncSessionLocal
from app.rbac.service import assign_role_to_user

async def go():
    async with AsyncSessionLocal() as db:
        result = await assign_role_to_user(
            'cc12ad77-be9d-45c5-b223-b82507e2d553',
            'admin',
            db
        )
        print(result)

asyncio.run(go())