"""One-time codes for multi-factor authentication (TOTP, RFC 6238).

This is what Google Authenticator, Microsoft Authenticator and similar apps
compute: a 6-digit code from a shared secret and the current 30-second time step,
using HMAC-SHA1 (the RFC default; the SHA-1 collision weakness does not affect HMAC).
Only the standard library is used.
"""
import base64
import hashlib
import hmac
import os
import struct
import time
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
WINDOW = 1          # also accept the step before and after (clock drift)


def generate_secret():
    """A random 160-bit secret, as base32 text (what authenticator apps expect)."""
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _code_for_step(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** DIGITS).zfill(DIGITS)


def current_step(for_time=None):
    return int((time.time() if for_time is None else for_time) // STEP_SECONDS)


def totp(secret, for_time=None):
    """The code that is valid right now (or at for_time)."""
    return _code_for_step(secret, current_step(for_time))


def verify_code(secret, code, last_used_step=0, for_time=None):
    """Check a typed code. Returns the matching time step, or None.

    A step at or before last_used_step is refused, so a code that was already
    used (for example one that was shoulder-surfed or intercepted) cannot be
    used a second time.
    """
    code = (code or "").strip()
    if not (len(code) == DIGITS and code.isdigit()):
        return None

    now_step = current_step(for_time)
    match = None
    for step in range(now_step - WINDOW, now_step + WINDOW + 1):
        if step > last_used_step and hmac.compare_digest(
            _code_for_step(secret, step), code
        ):
            match = step
    return match


def group(secret, size=4):
    """'ABCDEFGH' -> 'ABCD EFGH', easier to read and type."""
    return " ".join(secret[i:i + size] for i in range(0, len(secret), size))


def provisioning_uri(secret, account, issuer="SecureVault"):
    label = quote(f"{issuer}:{account}")
    return (f"otpauth://totp/{label}?secret={secret}"
            f"&issuer={quote(issuer)}&digits={DIGITS}&period={STEP_SECONDS}")