import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("EVIAN_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.environ.get("EVIAN_DB_PATH", str(DATA_DIR / "evian_hub.db")))
DATABASE_URL = os.environ.get("DATABASE_URL", "")

# Secret key for HMAC/CSRF signing; in production set EVIAN_SECRET_KEY in environment variables
_DEFAULT_SECRET_FILE = DATA_DIR / ".secret_key"


def _load_or_create_secret() -> str:
    env_secret = os.environ.get("EVIAN_SECRET_KEY")
    if env_secret:
        return env_secret
    if _DEFAULT_SECRET_FILE.exists():
        return _DEFAULT_SECRET_FILE.read_text(encoding="utf-8").strip()
    generated = secrets.token_urlsafe(48)
    _DEFAULT_SECRET_FILE.write_text(generated, encoding="utf-8")
    try:
        os.chmod(_DEFAULT_SECRET_FILE, 0o600)
    except OSError:
        pass
    return generated


SECRET_KEY = _load_or_create_secret()

# Environment flags
ENV = os.environ.get("EVIAN_ENV", "development").lower()
IS_PRODUCTION = ENV == "production"

# Session & token lifetimes (seconds)
SESSION_TTL_SECONDS = int(os.environ.get("SESSION_TTL_SECONDS", 60 * 60 * 24 * 7))  # 7 days
RESET_TOKEN_TTL_SECONDS = 60 * 30  # 30 minutes
VERIFY_TOKEN_TTL_SECONDS = 60 * 60 * 24  # 24 hours

# Optional Resend API for transactional email (free tier: 3,000/month, 100/day)
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "")
EMAIL_FROM = os.environ.get("EVIAN_EMAIL_FROM", "Evian Hub <onboarding@resend.dev>")
APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://127.0.0.1:8000")

# Admin bootstrap secret (optional; used for initial admin promotion CLI/endpoint)
ADMIN_BOOTSTRAP_TOKEN = os.environ.get("EVIAN_ADMIN_BOOTSTRAP_TOKEN", "")

# Optional Linkvertise Anti-Bypass token (set in Render Environment Variables)
LINKVERTISE_ANTI_BYPASS_TOKEN = os.environ.get("LINKVERTISE_ANTI_BYPASS_TOKEN", "")
