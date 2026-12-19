"""Shows key generation, encryption and decryption working end to end,
what happens when someone interferes, and what the key size costs.

Uses a THROWAWAY key and made-up data. Your real key is never touched.
Usage:  python crypto_demo.py
"""
import base64
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_utils import decrypt_field, encrypt_field, field_context, mask_national_id

print("1. KEY GENERATION")
key_text = base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode()
aes = AESGCM(base64.urlsafe_b64decode(key_text))
print(f"   New random 256-bit key (shown for the demo only): {key_text[:10]}...\n")

national_id = "61101-5550001-1"          # made-up number
context = field_context("C-0001", "national_id")

print("2. ENCRYPT")
token = encrypt_field(national_id, context, aes)
print(f"   Plain text : {national_id}")
print(f"   Stored as  : {token}\n")

print("3. DECRYPT")
print(f"   Recovered  : {decrypt_field(token, context, aes)}")
print(f"   Masked view for auditors: {mask_national_id(national_id)}\n")

print("4. SAME VALUE, ENCRYPTED TWICE")
second = encrypt_field(national_id, context, aes)
print(f"   Same ciphertext? {token == second}  (a fresh random nonce each time)\n")


def attempt(title, func):
    try:
        func()
        print(f"   {title:<48} -> NOT detected")
    except InvalidTag:
        print(f"   {title:<48} -> DETECTED (decryption refused)")


print("5. ATTACKS")
raw = bytearray(base64.urlsafe_b64decode(token))
raw[20] ^= 1                              # flip one bit of the ciphertext
flipped = base64.urlsafe_b64encode(bytes(raw)).decode()
attempt("Flip one bit of the stored value",
        lambda: decrypt_field(flipped, context, aes))
attempt("Move the value to another customer's record",
        lambda: decrypt_field(token, field_context("C-0002", "national_id"), aes))
attempt("Move the value into a different field",
        lambda: decrypt_field(token, field_context("C-0001", "monthly_income"), aes))
other = AESGCM(AESGCM.generate_key(bit_length=256))
attempt("Decrypt with a different key",
        lambda: decrypt_field(token, context, other))

print("\n6. COST OF KEY SIZE (10,000 encrypt + decrypt operations, this machine)")
for bits in (128, 256):
    candidate = AESGCM(AESGCM.generate_key(bit_length=bits))
    start = time.perf_counter()
    for _ in range(10_000):
        t = encrypt_field(national_id, context, candidate)
        decrypt_field(t, context, candidate)
    elapsed = time.perf_counter() - start
    print(f"   AES-{bits}-GCM: {elapsed * 1000:7.1f} ms total, "
          f"{elapsed / 10_000 * 1_000_000:6.1f} microseconds per round trip")