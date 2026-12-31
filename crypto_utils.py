"""Encryption of sensitive customer fields (data at rest), plus a keyed fingerprint
of the CNIC for duplicate detection.

Encryption: AES-256-GCM, an authenticated cipher. It hides the data AND detects
any change to it. Each value gets a fresh random 96-bit nonce, and is bound to
its customer and field name ("context"), so encrypted values cannot be copied
from one row or field into another without being noticed.

Fingerprint: HMAC-SHA256 of the 13 CNIC digits with a SEPARATE secret key. The same
CNIC always gives the same fingerprint, so duplicates can be found without
decrypting anything, but the fingerprint cannot be reversed or guessed offline
(a CNIC has few possibilities, so an unkeyed hash would be easy to brute-force).

The keys are NOT stored in the code or in the database. Each comes from an
environment variable, or from a file in instance/ (created once):
    DATA_KEY   / instance/data_key.txt    encrypts the fields
    INDEX_KEY  / instance/index_key.txt   makes the CNIC fingerprints
"""
import base64
import hashlib
import hmac
import os
import re
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent
KEY_FILE = BASE_DIR / "instance" / "data_key.txt"
INDEX_KEY_FILE = BASE_DIR / "instance" / "index_key.txt"
NONCE_BYTES = 12   # 96 bits, the standard size for GCM


def generate_key():
    """Create a new random 256-bit key, as URL-safe text."""
    return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode()


def _load_key_from(env_name, key_file):
    text = os.environ.get(env_name)
    if not text:
        key_file.parent.mkdir(exist_ok=True)
        if not key_file.exists():
            key_file.write_text(generate_key())
        text = key_file.read_text().strip()

    key = base64.urlsafe_b64decode(text)
    if len(key) != 32:
        raise ValueError(f"{env_name} must be exactly 32 bytes (256 bits).")
    return key


def _load_key():
    return _load_key_from("DATA_KEY", KEY_FILE)


_AES = AESGCM(_load_key())
_INDEX_KEY = _load_key_from("INDEX_KEY", INDEX_KEY_FILE)


def field_context(customer_id, field):
    """The 'label' an encrypted value is bound to."""
    return f"customers:{customer_id}:{field}"


def encrypt_field(plaintext, context, aes=None):
    """Encrypt text. Returns base64 of: nonce + ciphertext + authentication tag."""
    nonce = os.urandom(NONCE_BYTES)
    sealed = (aes or _AES).encrypt(nonce, plaintext.encode("utf-8"), context.encode("utf-8"))
    return base64.urlsafe_b64encode(nonce + sealed).decode()


def decrypt_field(token, context, aes=None):
    """Decrypt text. Raises cryptography.exceptions.InvalidTag if the value was
    changed, moved to another row or field, or the key is wrong."""
    raw = base64.urlsafe_b64decode(token)
    nonce, sealed = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
    return (aes or _AES).decrypt(nonce, sealed, context.encode("utf-8")).decode("utf-8")


def normalize_cnic(value):
    """'61101-5550001-1', '61101 5550001 1' or '6110155500011' -> '6110155500011'.
    Raises ValueError unless there are exactly 13 digits."""
    digits = re.sub(r"[\s-]", "", str(value))
    if not re.fullmatch(r"\d{13}", digits):
        raise ValueError("A CNIC must have exactly 13 digits (format 12345-1234567-1).")
    return digits


def format_cnic(digits):
    """'6110155500011' -> '61101-5550001-1'."""
    return f"{digits[:5]}-{digits[5:12]}-{digits[12]}"


def cnic_fingerprint(value, key=None):
    """Keyed fingerprint (64 hex characters) used to detect duplicate CNICs."""
    digits = normalize_cnic(value)
    message = ("cnic:" + digits).encode("utf-8")      # "cnic:" keeps uses separate
    return hmac.new(key or _INDEX_KEY, message, hashlib.sha256).hexdigest()


def mask_national_id(value):
    """'61101-5550001-1' -> '*****-*******-1' (digits hidden, last one kept)."""
    return re.sub(r"\d", "*", value[:-1]) + value[-1:]
