"""Encryption of sensitive customer fields (data at rest).

Algorithm: AES-256-GCM, an authenticated cipher. It hides the data AND detects
any change to it. Each value gets a fresh random 96-bit nonce, and is bound to
its customer and field name ("context"), so encrypted values cannot be copied
from one row or field into another without being noticed.

The key is NOT stored in the code or in the database. It comes from the
DATA_KEY environment variable, or from instance/data_key.txt (created once).
"""
import base64
import os
import re
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent
KEY_FILE = BASE_DIR / "instance" / "data_key.txt"
NONCE_BYTES = 12   # 96 bits, the standard size for GCM


def generate_key():
    """Create a new random 256-bit key, as URL-safe text."""
    return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode()


def _load_key():
    text = os.environ.get("DATA_KEY")
    if not text:
        KEY_FILE.parent.mkdir(exist_ok=True)
        if not KEY_FILE.exists():
            KEY_FILE.write_text(generate_key())
        text = KEY_FILE.read_text().strip()

    key = base64.urlsafe_b64decode(text)
    if len(key) != 32:
        raise ValueError("The data key must be exactly 32 bytes (256 bits).")
    return key


_AES = AESGCM(_load_key())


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


def mask_national_id(value):
    """'61101-5550001-1' -> '*****-*******-1' (digits hidden, last one kept)."""
    return re.sub(r"\d", "*", value[:-1]) + value[-1:]