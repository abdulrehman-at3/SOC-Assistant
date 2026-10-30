"""Environment-driven configuration. Secrets are never stored in source control."""
import os
import secrets
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.0.0"


def load_env_file(path=None):
    """Tiny .env loader (KEY=VALUE per line). Existing environment variables win."""
    path = Path(path or ROOT / ".env")
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _bool(name, default=False):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def load_config():
    load_env_file()
    env = os.getenv("SOCASSIST_ENV", "development").lower()
    secret = os.getenv("SECRET_KEY")
    if not secret:
        if env == "production":
            raise RuntimeError("SECRET_KEY must be set when SOCASSIST_ENV=production")
        secret = secrets.token_hex(32)  # ephemeral: sessions reset on restart
    if env == "production" and (len(secret) < 32 or secret.lower().startswith("change-me")):
        raise RuntimeError("SECRET_KEY is too short or still the .env.example placeholder - generate a real one")
    return {
        "ENV": env,
        "SECRET_KEY": secret,
        "DATABASE": os.getenv("DATABASE_PATH", str(ROOT / "database" / "socassist.db")),
        "DATA_DIR": os.getenv("DATA_DIR", str(ROOT / "data")),
        "FRONTEND_DIR": str(ROOT / "frontend"),
        "AUTO_SEED": _bool("AUTO_SEED", env != "production"),
        # session / cookie hardening
        "SESSION_COOKIE_NAME": "socassist_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Strict",
        "SESSION_COOKIE_SECURE": _bool("SESSION_COOKIE_SECURE", env == "production"),
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=8),  # absolute maximum
        "SESSION_IDLE_TIMEOUT": int(os.getenv("SESSION_IDLE_MINUTES", "30")) * 60,
        # authentication
        "PASSWORD_HASH_METHOD": os.getenv("PASSWORD_HASH_METHOD", "pbkdf2:sha256:600000"),
        "LOGIN_MAX_ATTEMPTS": int(os.getenv("LOGIN_MAX_ATTEMPTS", "5")),
        "LOGIN_WINDOW_SECONDS": int(os.getenv("LOGIN_WINDOW_SECONDS", "600")),
        "MAX_CONTENT_LENGTH": 2 * 1024 * 1024,
        # demo accounts (used by the seeder only)
        "DEMO_ADMIN_PASSWORD": os.getenv("DEMO_ADMIN_PASSWORD"),
        "DEMO_ANALYST_PASSWORD": os.getenv("DEMO_ANALYST_PASSWORD"),
        "JSON_SORT_KEYS": False,
    }
