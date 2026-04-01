from fastapi import APIRouter, Depends, Request, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.redis_client import get_redis
from app.auth import service
from app.auth.schemas import (
    RegisterRequest, LoginRequest, TokenResponse,
    RefreshRequest, MFASetupResponse, MFAVerifyRequest, MessageResponse
)
from app.middleware.jwt_middleware import get_current_user
from app.middleware.anomaly import check_geo_anomaly, record_failed_attempt, check_brute_force
from app.middleware.rate_limiter import limiter
from app.audit.service import write_audit_log

router = APIRouter()


@router.post("/register", response_model=MessageResponse)
@limiter.limit("5/minute")
async def register(
    request: Request,
    body: RegisterRequest,
    db: AsyncSession = Depends(get_db)
):
    await service.register_user(body.email, body.password, db)
    await write_audit_log(
        "REGISTER", db,
        ip=request.client.host,
        metadata={"email": body.email}
    )
    return {"message": "User registered successfully"}


@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")
async def login(
    request: Request,
    body: LoginRequest,
    db: AsyncSession = Depends(get_db),
    redis=Depends(get_redis)
):
    ip = request.client.host
    ua = request.headers.get("user-agent", "")

    # Brute force check
    if await check_brute_force(ip, "login"):
        await write_audit_log(
            "LOGIN_FAILED", db, ip=ip,
            metadata={"reason": "brute_force_blocked", "email": body.email}
        )
        raise HTTPException(
            status_code=429,
            detail="Too many failed attempts. Try again in 15 minutes."
        )

    try:
        access_token, refresh_token = await service.login_user(
            body.email, body.password, body.totp_code, ip, db, redis
        )
        await write_audit_log(
            "LOGIN_SUCCESS", db, ip=ip, user_agent=ua,
            metadata={"email": body.email}
        )
    except HTTPException as e:
        if e.status_code == 401:
            await record_failed_attempt(ip, "login")
            await write_audit_log(
                "LOGIN_FAILED", db, ip=ip,
                metadata={"email": body.email}
            )
        raise

    return {"access_token": access_token, "refresh_token": refresh_token}


@router.post("/refresh", response_model=TokenResponse)
@limiter.limit("10/minute")
async def refresh(
    request: Request,
    body: RefreshRequest,
    db: AsyncSession = Depends(get_db),
    redis=Depends(get_redis)
):
    access_token, refresh_token = await service.refresh_tokens(
        body.refresh_token, db, redis
    )
    return {"access_token": access_token, "refresh_token": refresh_token}


@router.post("/logout", response_model=MessageResponse)
async def logout(
    request: Request,
    current_user: dict = Depends(get_current_user),
    redis=Depends(get_redis),
    db: AsyncSession = Depends(get_db)
):
    jti = current_user.get("jti")
    if jti:
        await redis.setex(f"blacklist:{jti}", 60 * 20, "1")
    await write_audit_log(
        "LOGOUT", db,
        user_id=current_user["sub"],
        ip=request.client.host
    )
    return {"message": "Logged out successfully"}


@router.get("/mfa/setup", response_model=MFASetupResponse)
async def mfa_setup(
    current_user: dict = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    secret, qr, uri = await service.setup_mfa(current_user["sub"], db)
    return {"secret": secret, "qr_code": qr, "uri": uri}


@router.post("/mfa/verify", response_model=MessageResponse)
async def mfa_verify(
    body: MFAVerifyRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    await service.verify_and_enable_mfa(current_user["sub"], body.totp_code, db)
    await write_audit_log(
        "MFA_ENABLED", db,
        user_id=current_user["sub"]
    )
    return {"message": "MFA enabled successfully"}


@router.get("/me")
async def get_me(
    request: Request,
    current_user: dict = Depends(get_current_user)
):
    await check_geo_anomaly(request, current_user["sub"])
    return {
        "user_id":     current_user["sub"],
        "roles":       current_user["roles"],
        "permissions": current_user["permissions"]
    }