from pydantic import BaseModel
from typing import Optional

class RoleCreate(BaseModel):
    name: str
    description: Optional[str] = None

class PermissionCreate(BaseModel):
    resource: str
    action: str

class AssignRoleRequest(BaseModel):
    user_id: str
    role_name: str

class AssignPermissionRequest(BaseModel):
    role_name: str
    resource: str
    action: str

class RoleResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    permissions: list[str] = []

    class Config:
        from_attributes = True