import pyotp
import qrcode
import io
import base64
from cryptography.fernet import Fernet
from app.config import get_settings

settings = get_settings()

def _get_fernet():
    key = settings.MFA_ENCRYPTION_KEY
    if not key:
        # Generate a key if not set — in production always set this in .env
        return Fernet(Fernet.generate_key())
    # Fernet key must be 32 url-safe base64 bytes
    return Fernet(key.encode() if isinstance(key, str) else key)

def generate_mfa_secret() -> str:
    return pyotp.random_base32()

def get_totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="IAM-Cloud-Security")

def generate_qr_base64(uri: str) -> str:
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()

def verify_totp(secret: str, code: str) -> bool:
    return pyotp.TOTP(secret).verify(code, valid_window=1)

def encrypt_secret(secret: str) -> str:
    return _get_fernet().encrypt(secret.encode()).decode()

def decrypt_secret(encrypted: str) -> str:
    return _get_fernet().decrypt(encrypted.encode()).decode()