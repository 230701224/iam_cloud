from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload
from fastapi import HTTPException
from app.models.role import Role
from app.models.permission import Permission
from app.models.user import User
import uuid


async def create_role(name: str, description: str, db: AsyncSession):
    existing = await db.execute(select(Role).where(Role.name == name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=400, detail=f"Role '{name}' already exists")
    role = Role(name=name, description=description)
    db.add(role)
    await db.commit()
    await db.refresh(role)
    return role


async def create_permission(resource: str, action: str, db: AsyncSession):
    existing = await db.execute(
        select(Permission)
        .where(Permission.resource == resource, Permission.action == action)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Permission already exists")
    perm = Permission(resource=resource, action=action)
    db.add(perm)
    await db.commit()
    await db.refresh(perm)
    return perm


async def assign_permission_to_role(role_name: str, resource: str,
                                     action: str, db: AsyncSession):
    result = await db.execute(
        select(Role).options(selectinload(Role.permissions))
        .where(Role.name == role_name)
    )
    role = result.scalar_one_or_none()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")

    result2 = await db.execute(
        select(Permission)
        .where(Permission.resource == resource, Permission.action == action)
    )
    perm = result2.scalar_one_or_none()
    if not perm:
        raise HTTPException(status_code=404, detail="Permission not found")

    if perm not in role.permissions:
        role.permissions.append(perm)
        await db.commit()
    return {"message": f"Permission {resource}:{action} assigned to {role_name}"}


async def assign_role_to_user(user_id: str, role_name: str, db: AsyncSession):
    result = await db.execute(
        select(User).options(selectinload(User.roles))
        .where(User.id == uuid.UUID(user_id))
    )
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    result2 = await db.execute(select(Role).where(Role.name == role_name))
    role = result2.scalar_one_or_none()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")

    if role not in user.roles:
        user.roles.append(role)
        await db.commit()
    return {"message": f"Role '{role_name}' assigned to user"}


async def list_roles(db: AsyncSession):
    result = await db.execute(
        select(Role).options(selectinload(Role.permissions))
    )
    roles = result.scalars().all()
    return [
        {
            "id": str(r.id),
            "name": r.name,
            "description": r.description,
            "permissions": [f"{p.resource}:{p.action}" for p in r.permissions]
        }
        for r in roles
    ]