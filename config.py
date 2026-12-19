import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
KEY_FILE = BASE_DIR / "instance" / "secret_key.txt"


def load_secret_key():
    """Use the SECRET_KEY environment variable if set, otherwise create
    a random key once and keep it in instance/ (never in the code)."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key

    KEY_FILE.parent.mkdir(exist_ok=True)
    if not KEY_FILE.exists():
        KEY_FILE.write_text(secrets.token_hex(32))
    return KEY_FILE.read_text().strip()


SECRET_KEY = load_secret_key()

# Session cookie settings
PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)  # auto sign-out
SESSION_COOKIE_HTTPONLY = True    # JavaScript cannot read the cookie
SESSION_COOKIE_SAMESITE = "Lax"   # limits cross-site sending of the cookie
SESSION_COOKIE_SECURE = True      # the cookie only travels over HTTPS

# Login lockout settings
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 5

# HTTPS certificate files (created by make_cert.py)
TLS_CERT = BASE_DIR / "instance" / "cert.pem"
TLS_KEY = BASE_DIR / "instance" / "key.pem"