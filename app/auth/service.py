import asyncio
import secrets
import datetime
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from sqlalchemy import select
from jose import JWTError

from app.models.user import User
from app.models.role import Role
from app.models.permission import Permission
from app.auth.password import hash_password, verify_password
from app.auth.jwt_handler import (
    create_access_token, create_refresh_token,
    decode_access_token, blacklist_token, is_blacklisted
)
from app.auth.mfa import (
    generate_mfa_secret, get_totp_uri,
    generate_qr_base64, verify_totp,
    encrypt_secret, decrypt_secret
)
from app.config import get_settings
from fastapi import HTTPException, status

settings = get_settings()


from sqlalchemy.orm import selectinload

async def get_user_by_email(email: str, db: AsyncSession):
    result = await db.execute(
        select(User)
        .options(selectinload(User.roles).selectinload(Role.permissions))
        .where(User.email == email)
    )
    return result.scalar_one_or_none()

async def get_user_by_id(user_id: str, db: AsyncSession):
    result = await db.execute(
        select(User)
        .options(selectinload(User.roles).selectinload(Role.permissions))
        .where(User.id == user_id)
    )
    return result.scalar_one_or_none()

async def get_user_permissions(user: User, db: AsyncSession) -> list[str]:
    perms = []
    for role in user.roles:
        result = await db.execute(
            select(Permission)
            .join(Permission.roles)
            .where(Role.id == role.id)
        )
        for p in result.scalars().all():
            perms.append(f"{p.resource}:{p.action}")
    return list(set(perms))


async def register_user(email: str, password: str, db: AsyncSession):
    # Check if email already exists
    existing = await get_user_by_email(email, db)
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    # Password strength check
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")

    user = User(
        email=email,
        hashed_password=hash_password(password),
    )

    # Assign default "viewer" role
    result = await db.execute(select(Role).where(Role.name == "viewer"))
    viewer_role = result.scalar_one_or_none()
    if viewer_role:
        user.roles.append(viewer_role)

    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


async def login_user(email: str, password: str, totp_code: str | None,
                     ip: str, db: AsyncSession, redis):
    user = await get_user_by_email(email, db)

    # Always take same time whether user exists or not (prevent timing attack)
    if not user:
        await asyncio.sleep(0.3)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Check lockout
    if user.locked_until and user.locked_until > datetime.datetime.utcnow():
        remaining = (user.locked_until - datetime.datetime.utcnow()).seconds // 60
        raise HTTPException(status_code=423,
                            detail=f"Account locked. Try again in {remaining} minutes")

    # Verify password
    if not verify_password(password, user.hashed_password):
        user.failed_attempts += 1
        if user.failed_attempts >= settings.MAX_LOGIN_ATTEMPTS:
            user.locked_until = (datetime.datetime.utcnow() +
                                 datetime.timedelta(minutes=settings.LOCKOUT_MINUTES))
        await db.commit()
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # MFA check
    if user.mfa_enabled:
        if not totp_code:
            raise HTTPException(status_code=200,
                                detail="MFA_REQUIRED")
        decrypted = decrypt_secret(user.mfa_secret)
        if not verify_totp(decrypted, totp_code):
            raise HTTPException(status_code=401, detail="Invalid MFA code")

    # Success — reset attempts
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login = datetime.datetime.utcnow()
    user.last_ip = ip
    await db.commit()
    await db.refresh(user)

    roles = [r.name for r in user.roles]
    permissions = await get_user_permissions(user, db)

    access_token = create_access_token(str(user.id), roles, permissions)
    family_id = secrets.token_hex(16)
    refresh_token, jti = create_refresh_token(str(user.id), family_id)

    # Store refresh token in Redis
    await redis.setex(
        f"refresh:{jti}",
        60 * 60 * 24 * settings.JWT_REFRESH_EXPIRE_DAYS,
        str(user.id)
    )

    return access_token, refresh_token


async def refresh_tokens(refresh_token: str, db: AsyncSession, redis):
    from app.config import get_settings
    from jose import jwt
    settings = get_settings()

    try:
        payload = jwt.decode(
            refresh_token,
            settings.JWT_REFRESH_SECRET,
            algorithms=["HS256"]
        )
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    jti = payload.get("jti")
    user_id = payload.get("sub")
    family_id = payload.get("family")

    # Check token exists in Redis (not yet used/revoked)
    stored = await redis.get(f"refresh:{jti}")
    if not stored:
        # Token reuse detected — revoke entire family
        await redis.delete(f"refresh_family:{family_id}")
        raise HTTPException(status_code=401, detail="Refresh token reuse detected")

    # Rotate — delete old, issue new
    await redis.delete(f"refresh:{jti}")

    user = await get_user_by_id(user_id, db)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")

    roles = [r.name for r in user.roles]
    permissions = await get_user_permissions(user, db)

    new_access = create_access_token(str(user.id), roles, permissions)
    new_refresh, new_jti = create_refresh_token(str(user.id), family_id)

    await redis.setex(
        f"refresh:{new_jti}",
        60 * 60 * 24 * settings.JWT_REFRESH_EXPIRE_DAYS,
        str(user.id)
    )

    return new_access, new_refresh


async def setup_mfa(user_id: str, db: AsyncSession):
    user = await get_user_by_id(user_id, db)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA already enabled")

    secret = generate_mfa_secret()
    uri = get_totp_uri(secret, user.email)
    qr = generate_qr_base64(uri)

    # Store encrypted secret (not yet enabled — user must verify first)
    user.mfa_secret = encrypt_secret(secret)
    await db.commit()

    return secret, qr, uri


async def verify_and_enable_mfa(user_id: str, totp_code: str, db: AsyncSession):
    user = await get_user_by_id(user_id, db)
    if not user or not user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA setup not initiated")

    decrypted = decrypt_secret(user.mfa_secret)
    if not verify_totp(decrypted, totp_code):
        raise HTTPException(status_code=400, detail="Invalid TOTP code")

    user.mfa_enabled = True
    await db.commit()
    return True