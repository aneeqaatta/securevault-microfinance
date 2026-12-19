"""Resets one user's MFA enrolment, for example after a lost phone.

Run by an administrator on the server. The user enrols again at their next
sign-in. The reset is recorded in the tamper-evident audit log.
Usage:  python reset_mfa.py officer.ali
"""
import sys

from audit_chain import add_entry
from database import get_db

if len(sys.argv) != 2:
    sys.exit("Usage: python reset_mfa.py <username>")

name = sys.argv[1]
conn = get_db()
user = conn.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()
if user is None:
    conn.close()
    sys.exit("No such user.")

conn.execute(
    "UPDATE users SET mfa_enabled = 0, totp_secret_enc = NULL, last_totp_step = 0 "
    "WHERE id = ?",
    (user["id"],),
)
add_entry(conn, "command line", "System", f"MFA enrolment reset for {name}")
conn.commit()
conn.close()
print(f"MFA enrolment reset for {name}. They will set it up again at next sign-in.")