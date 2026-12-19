"""DEVELOPMENT ONLY: prints the codes the server expects for a user right now.

Use it to find out whether a phone and the server disagree (wrong key typed,
wrong phone clock, old entry in the app). It can only work because it holds the
data key, which is exactly why instance/data_key.txt must stay private.

Usage:  python totp_helper.py auditor.sara
"""
import sys
import time

import totp
from crypto_utils import decrypt_field
from database import get_db

name = sys.argv[1] if len(sys.argv) > 1 else input("Username: ").strip()

conn = get_db()
row = conn.execute(
    "SELECT id, totp_secret_enc, mfa_enabled FROM users WHERE username = ?", (name,)
).fetchone()
conn.close()

if row is None:
    sys.exit("No such user.")
if not row["totp_secret_enc"]:
    sys.exit("This user has not reached the setup page yet.")

secret = decrypt_field(row["totp_secret_enc"], f"users:{row['id']}:totp_secret")
now = time.time()

print(f"User          : {name}  (MFA enrolled: {'yes' if row['mfa_enabled'] else 'no'})")
print(f"Computer time : {time.strftime('%H:%M:%S', time.localtime(now))}")
print(f"Setup key     : {totp.group(secret)}")
print(f"Code right now: {totp.totp(secret, now)}   (valid for {30 - int(now) % 30} more seconds)")
print(f"Previous code : {totp.totp(secret, now - 30)}")
print(f"Next code     : {totp.totp(secret, now + 30)}")