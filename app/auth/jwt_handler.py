from jose import jwt
from datetime import datetime, timedelta, timezone
import secrets
from app.config import get_settings

settings = get_settings()
ALGORITHM = "HS256"

def create_access_token(user_id: str, roles: list, permissions: list) -> str:
    payload = {
        "sub": user_id,
        "roles": roles,
        "permissions": permissions,
        "type": "access",
        "jti": secrets.token_hex(16),
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=settings.JWT_ACCESS_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, settings.JWT_ACCESS_SECRET, algorithm=ALGORITHM)

def create_refresh_token(user_id: str, family_id: str) -> tuple[str, str]:
    jti = secrets.token_hex(32)
    payload = {
        "sub": user_id,
        "type": "refresh",
        "jti": jti,
        "family": family_id,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(days=settings.JWT_REFRESH_EXPIRE_DAYS),
    }
    return jwt.encode(payload, settings.JWT_REFRESH_SECRET, algorithm=ALGORITHM), jti

def decode_access_token(token: str) -> dict:
    return jwt.decode(token, settings.JWT_ACCESS_SECRET, algorithms=[ALGORITHM])

async def blacklist_token(jti: str, expire_seconds: int):
    from app.redis_client import get_redis
    r = await get_redis()
    await r.setex(f"blacklist:{jti}", expire_seconds, "1")

async def is_blacklisted(jti: str) -> bool:
    from app.redis_client import get_redis
    r = await get_redis()
    return bool(await r.exists(f"blacklist:{jti}"))