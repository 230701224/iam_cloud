import json
import datetime
from fastapi import Request
from app.redis_client import get_redis


async def check_geo_anomaly(request: Request, user_id: str):
    """
    Detects impossible travel by tracking the last known
    IP per user and flagging sudden changes.
    """
    redis = await get_redis()
    ip = request.client.host
    key = f"last_ip:{user_id}"
    last_ip = await redis.get(key)

    if last_ip and last_ip != ip:
        # Log the anomaly
        anomaly = {
            "user_id": user_id,
            "previous_ip": last_ip,
            "current_ip": ip,
            "timestamp": datetime.datetime.utcnow().isoformat(),
            "event": "IP_CHANGE_DETECTED"
        }
        # Store anomaly in Redis list for audit
        await redis.lpush("anomalies", json.dumps(anomaly))
        await redis.ltrim("anomalies", 0, 999)  # keep last 1000
        print(f"⚠ ANOMALY: User {user_id} switched IP {last_ip} → {ip}")

    # Update last known IP (expires in 24 hours)
    await redis.setex(key, 60 * 60 * 24, ip)


async def check_brute_force(ip: str, endpoint: str) -> bool:
    """Returns True if IP should be blocked."""
    redis = await get_redis()
    key = f"bf:{endpoint}:{ip}"
    count = await redis.get(key)
    if count and int(count) >= 10:
        return True
    return False


async def record_failed_attempt(ip: str, endpoint: str):
    """Increments failed attempt counter with 15 min expiry."""
    redis = await get_redis()
    key = f"bf:{endpoint}:{ip}"
    await redis.incr(key)
    await redis.expire(key, 60 * 15)