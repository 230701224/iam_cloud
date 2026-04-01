from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.rbac import service
from app.rbac.schemas import (
    RoleCreate, PermissionCreate,
    AssignRoleRequest, AssignPermissionRequest
)
from app.middleware.jwt_middleware import get_current_user

router = APIRouter()


@router.post("/roles")
async def create_role(
    body: RoleCreate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    role = await service.create_role(body.name, body.description, db)
    return {"id": str(role.id), "name": role.name}


@router.get("/roles")
async def list_roles(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    return await service.list_roles(db)


@router.post("/permissions")
async def create_permission(
    body: PermissionCreate,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    perm = await service.create_permission(body.resource, body.action, db)
    return {"id": str(perm.id), "resource": perm.resource, "action": perm.action}


@router.post("/assign-permission")
async def assign_permission(
    body: AssignPermissionRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    return await service.assign_permission_to_role(
        body.role_name, body.resource, body.action, db
    )


@router.post("/assign-role")
async def assign_role(
    body: AssignRoleRequest,
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    return await service.assign_role_to_user(body.user_id, body.role_name, db)