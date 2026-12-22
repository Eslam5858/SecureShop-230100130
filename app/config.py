import os
from datetime import timedelta

from dotenv import load_dotenv

load_dotenv()


def _flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
IS_PRODUCTION = APP_ENV == "production"

# keys that must never be used even if they are long enough
WEAK_KEYS = {"put-a-long-random-string-here", "change-me", "secret", "dev"}


class Config:
    APP_ENV = APP_ENV
    IS_PRODUCTION = IS_PRODUCTION

    # validated in create_app(): the app refuses to start without a strong key
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///secureshop.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 1024 * 1024  # 1 MB request bodies are plenty for this site

    # Session cookie hardening
    SESSION_COOKIE_NAME = "__Host-session" if IS_PRODUCTION else "session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = IS_PRODUCTION  # cookies only over HTTPS in production
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SECURE = IS_PRODUCTION
    SESSION_PROTECTION = "strong"

    # Reverse proxy: how many proxies sit in front of the app (0 = none, do NOT trust
    # X-Forwarded-* headers). Set TRUSTED_PROXY_COUNT=1 behind nginx / a load balancer.
    TRUSTED_PROXY_COUNT = _int("TRUSTED_PROXY_COUNT", 0)

    # Rate limiter storage: memory (single process) or Redis (several workers)
    REDIS_URL = os.environ.get("REDIS_URL")

    # Email (SMTP). Without MAIL_SERVER, development prints emails to the terminal;
    # production refuses to start (links must never end up in logs).
    MAIL_SERVER = os.environ.get("MAIL_SERVER")
    MAIL_PORT = _int("MAIL_PORT", 587)
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD")
    MAIL_USE_TLS = _flag("MAIL_USE_TLS", True)
    MAIL_FROM = os.environ.get("MAIL_FROM", "SecureShop <no-reply@localhost>")
    MAIL_SEND_ASYNC = True

    # Admin hardening
    ADMIN_REQUIRE_TOTP = _flag("ADMIN_REQUIRE_TOTP", True)
    ADMIN_CREDIT_MAX_PER_REQUEST_EGP = _int("ADMIN_CREDIT_MAX_PER_REQUEST_EGP", 10000)
    ADMIN_CREDIT_MAX_PER_DAY_EGP = _int("ADMIN_CREDIT_MAX_PER_DAY_EGP", 50000)
    ADMIN_CREDIT_MAX_PER_HOUR_COUNT = _int("ADMIN_CREDIT_MAX_PER_HOUR_COUNT", 10)

    # Constant-time floor for register (hides "email exists" behind equal latency)
    REGISTER_MIN_SECONDS = 0.6

    # emailed links are built from this, never from the request's Host header
    PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://127.0.0.1:5000").rstrip("/")

    TESTING = False


def validate_config(app) -> None:
    """Fail closed: refuse to start with missing/weak secrets or unsafe production setup."""
    key = app.config.get("SECRET_KEY")
    if not key or len(key) < 32 or key.lower() in WEAK_KEYS:
        raise RuntimeError(
            "SECRET_KEY must be set to a random value of at least 32 characters.\n"
            "Generate one with:\n"
            "  python -c \"import secrets; print(secrets.token_hex(32))\""
        )
    if app.config.get("IS_PRODUCTION"):
        if not app.config.get("MAIL_SERVER") and not app.config.get("TESTING"):
            raise RuntimeError("MAIL_SERVER must be configured when APP_ENV=production.")
        if not app.config.get("SESSION_COOKIE_SECURE"):
            raise RuntimeError("SESSION_COOKIE_SECURE must be True in production.")
