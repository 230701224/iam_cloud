from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.models.audit_log import AuditLog
from app.audit.service import verify_audit_chain
from app.middleware.jwt_middleware import get_current_user

router = APIRouter()


@router.get("/logs")
async def get_audit_logs(
    limit: int = Query(50, le=200),
    offset: int = Query(0),
    action: str = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    if "audit:read" not in current_user["permissions"]:
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    query = select(AuditLog).order_by(AuditLog.timestamp.desc())
    if action:
        query = query.where(AuditLog.action == action)
    query = query.limit(limit).offset(offset)

    result = await db.execute(query)
    logs = result.scalars().all()

    return [
        {
            "id":          str(log.id),
            "action":      log.action,
            "user_id":     str(log.user_id) if log.user_id else None,
            "resource":    log.resource,
            "ip_address":  log.ip_address,
            "metadata":    log.metadata_,
            "timestamp":   log.timestamp.isoformat(),
            "record_hash": log.record_hash[:16] + "...",
        }
        for log in logs
    ]


@router.get("/verify")
async def verify_chain(
    db: AsyncSession = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    if "audit:read" not in current_user["permissions"]:
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    return await verify_audit_chain(db)