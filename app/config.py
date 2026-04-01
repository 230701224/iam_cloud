# app/config.py
from pydantic_settings import BaseSettings
from functools import lru_cache

class Settings(BaseSettings):
    APP_NAME: str = "IAM-Cloud-Security"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str
    REDIS_URL: str

    # JWT — two separate keys for access vs refresh
    JWT_ACCESS_SECRET: str          # 256-bit random hex
    JWT_REFRESH_SECRET: str         # different 256-bit random hex
    JWT_ACCESS_EXPIRE_MINUTES: int = 15      # short-lived
    JWT_REFRESH_EXPIRE_DAYS: int = 7

    # Security
    ARGON2_TIME_COST: int = 3
    ARGON2_MEMORY_COST: int = 65536
    MAX_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_MINUTES: int = 15
    ALLOWED_ORIGINS: list[str] = []

    # Vault / secrets backend
    VAULT_ADDR: str = ""
    VAULT_TOKEN: str = ""

    class Config:
        env_file = ".env"

@lru_cache
def get_settings() -> Settings:
    return Settings()