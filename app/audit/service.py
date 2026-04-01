import hashlib
import json
import datetime
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.audit_log import AuditLog


AUDIT_EVENTS = {
    "LOGIN_SUCCESS":          "User logged in successfully",
    "LOGIN_FAILED":           "Failed login attempt",
    "LOGIN_UNKNOWN_USER":     "Login attempt for unknown email",
    "LOGOUT":                 "User logged out",
    "MFA_FAILED":             "Invalid MFA code entered",
    "MFA_ENABLED":            "MFA enabled for account",
    "REGISTER":               "New user registered",
    "PERMISSION_DENIED":      "Access denied — insufficient permissions",
    "ROLE_ASSIGNED":          "Role assigned to user",
    "PASSWORD_CHANGED":       "Password changed",
    "ACCOUNT_LOCKED":         "Account locked after failed attempts",
    "TOKEN_REFRESHED":        "Access token refreshed",
    "TOKEN_REVOKED":          "Token blacklisted on logout",
    "IP_CHANGE_DETECTED":     "User IP address changed",
    "SUPER_ADMIN_IP_BLOCKED": "Super admin blocked from unknown IP",
}


async def write_audit_log(
    action: str,
    db: AsyncSession,
    user_id: str = None,
    resource: str = None,
    ip: str = None,
    user_agent: str = None,
    metadata: dict = None,
):
    result = await db.execute(
        select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(1)
    )
    last = result.scalar_one_or_none()
    prev_hash = last.record_hash if last else "GENESIS"

    # Fix: use ONE fixed timestamp for both hashing and storing
    now = datetime.datetime.utcnow()
    now_str = now.isoformat()

    record_data = {
        "action":    action,
        "user_id":   str(user_id) if user_id else None,
        "resource":  resource,
        "ip":        ip,
        "metadata":  metadata,
        "prev_hash": prev_hash,
        "timestamp": now_str,       # same value used in hash AND stored
    }

    record_hash = hashlib.sha256(
        json.dumps(record_data, sort_keys=True).encode()
    ).hexdigest()

    log = AuditLog(
        user_id=user_id,
        action=action,
        resource=resource,
        ip_address=ip,
        user_agent=user_agent,
        metadata_=json.dumps(metadata) if metadata else None,
        prev_hash=prev_hash,
        record_hash=record_hash,
        timestamp=now,              # same datetime object
    )
    db.add(log)
    await db.commit()
    return log


async def verify_audit_chain(db: AsyncSession) -> dict:
    result = await db.execute(
        select(AuditLog).order_by(AuditLog.timestamp.asc())
    )
    logs = result.scalars().all()

    broken = []
    prev_hash = "GENESIS"

    for log in logs:
        record_data = {
            "action":    log.action,
            "user_id":   str(log.user_id) if log.user_id else None,
            "resource":  log.resource,
            "ip":        log.ip_address,
            "metadata":  json.loads(log.metadata_) if log.metadata_ else None,
            "prev_hash": log.prev_hash,
            "timestamp": log.timestamp.isoformat(),  # must match exactly
        }
        expected_hash = hashlib.sha256(
            json.dumps(record_data, sort_keys=True).encode()
        ).hexdigest()

        if log.prev_hash != prev_hash:
            broken.append({
                "log_id": str(log.id),
                "issue": "broken chain — prev_hash mismatch"
            })
        if log.record_hash != expected_hash:
            broken.append({
                "log_id": str(log.id),
                "issue": "tampered record — hash mismatch"
            })

        prev_hash = log.record_hash

    return {
        "total_records": len(logs),
        "chain_intact":  len(broken) == 0,
        "broken_links":  broken,
    }