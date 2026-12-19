"""Tests the two-step sign-in: password first, then a one-time code.

Runs on a temporary copy of the database, so real data is never touched.
The test accounts get a made-up password in the COPY only.
Usage:  python test_mfa.py
"""
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

import database

# Point the app at a throwaway copy of the database BEFORE importing it.
tmp_dir = tempfile.mkdtemp()
tmp_db = Path(tmp_dir) / "test.db"
shutil.copy(database.DB_PATH, tmp_db)
database.DB_PATH = tmp_db

from werkzeug.security import generate_password_hash  # noqa: E402

from app import app, totp_context  # noqa: E402
from audit_chain import verify_chain  # noqa: E402
from crypto_utils import decrypt_field  # noqa: E402
import totp  # noqa: E402

PASSWORD = "Test-Only-Password-1"       # exists only in the temporary copy
results = []


def check(label, condition):
    results.append(condition)
    print(f"{'PASS' if condition else 'FAIL  <<<'}  {label}")


def db():
    conn = sqlite3.connect(tmp_db)
    conn.row_factory = sqlite3.Row
    return conn


# Start every test account from a clean slate, whatever state the real database is
# in. Staff who already enrolled a phone (or were locked out) would otherwise make
# the first-time-enrolment checks fail.
conn = db()
for name in ("officer.ahmed", "auditor.sara", "officer.kamran"):
    conn.execute(
        "UPDATE users SET password_hash = ?, mfa_enabled = 0, totp_secret_enc = NULL, "
        "last_totp_step = 0, failed_attempts = 0, locked_until = NULL "
        "WHERE username = ?",
        (generate_password_hash(PASSWORD), name),
    )
conn.commit()
conn.close()


def sign_in(client, username, password=PASSWORD):
    return client.post("/login", data={"username": username, "password": password})


def where(response):
    return response.headers.get("Location", "")


def secret_of(username):
    c = db()
    row = c.execute("SELECT id, totp_secret_enc FROM users WHERE username = ?",
                    (username,)).fetchone()
    c.close()
    return decrypt_field(row["totp_secret_enc"], totp_context(row["id"]))


def wrong_codes(secret, how_many):
    """Codes that are definitely not valid right now."""
    valid = {totp.totp(secret, time.time() + d * 30) for d in (-1, 0, 1)}
    out, n = [], 1
    while len(out) < how_many:
        candidate = f"{n:06d}"
        if candidate not in valid:
            out.append(candidate)
        n += 1
    return out


print("THE CODE ALGORITHM")
rfc = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
check("Matches the official RFC 6238 test value (T=59)", totp.totp(rfc, 59) == "287082")
check("Matches the official RFC 6238 test value (T=1234567890)",
      totp.totp(rfc, 1234567890) == "005924")

print("\nTHE PASSWORD ALONE IS NOT ENOUGH")
client = app.test_client()
r = sign_in(client, "officer.ahmed")
check("Right password sends a first-time user to MFA setup",
      r.status_code == 302 and "/mfa/setup" in where(r))
check("...but no page is open yet (customers redirects to login)",
      "/login" in where(client.get("/customers")))
check("...and the dashboard is closed too",
      "/login" in where(client.get("/dashboard")))

print("\nENROLMENT")
import importlib.util  # noqa: E402

page = client.get("/mfa/setup")
check("Setup page loads and shows a setup key", page.status_code == 200)
check("Setup page tells browsers not to keep a copy (it shows a secret)",
      "no-store" in page.headers.get("Cache-Control", ""))
if importlib.util.find_spec("segno"):
    check("Setup page shows a scannable QR code",
          "data:image/svg+xml" in page.get_data(as_text=True))
else:
    print("SKIP  QR code check (the segno library is not installed)")
secret = secret_of("officer.ahmed")
check("The stored MFA secret is encrypted (not in the database file as text)",
      secret.encode() not in tmp_db.read_bytes())

r = client.post("/mfa/setup", data={"code": wrong_codes(secret, 1)[0]})
check("A wrong code does not enrol or sign in",
      r.status_code == 200 and "/login" in where(client.get("/dashboard")))

r = client.post("/mfa/setup", data={"code": totp.totp(secret)})
check("The right code enrols and signs in", r.status_code == 302 and "/dashboard" in where(r))
check("The dashboard is now open", client.get("/dashboard").status_code == 200)

print("\nSIGNING IN AGAIN")
client.post("/logout")
r = sign_in(client, "officer.ahmed")
check("An enrolled user is sent to the code page", "/login/mfa" in where(r))

r = client.post("/login/mfa", data={"code": totp.totp(secret)})
check("Replay: the code that was already used is refused",
      r.status_code == 200 and "/login" in where(client.get("/dashboard")))

r = client.post("/login/mfa", data={"code": totp.totp(secret, time.time() + 30)})
check("A fresh code (next time step) is accepted",
      r.status_code == 302 and client.get("/dashboard").status_code == 200)

print("\nADVERSE CONDITIONS")
client = app.test_client()
sign_in(client, "officer.kamran")
check("A disabled account gets no MFA step at all",
      "/login" in where(client.get("/mfa/setup")))

client = app.test_client()
sign_in(client, "auditor.sara")
client.get("/mfa/setup")                      # the browser follows the redirect
sara_secret = secret_of("auditor.sara")
client.post("/mfa/setup", data={"code": totp.totp(sara_secret)})
client.post("/logout")
sign_in(client, "auditor.sara")
for code in wrong_codes(sara_secret, 5):
    client.post("/login/mfa", data={"code": code})
c = db()
locked = c.execute("SELECT locked_until FROM users WHERE username = 'auditor.sara'"
                   ).fetchone()[0]
c.close()
check("Five wrong codes lock the account", locked is not None)

r = client.post("/login/mfa", data={"code": totp.totp(sara_secret, time.time() + 30)})
check("While locked, even a correct code is refused",
      "/login" in where(client.get("/dashboard")))
r = sign_in(client, "auditor.sara")
check("While locked, even the correct password is refused", r.status_code == 200)

client = app.test_client()
with client.session_transaction() as sess:
    sess["mfa_user_id"] = 1
    sess["mfa_started"] = int(time.time()) - 3600     # an hour ago
check("An old, half-finished sign-in has expired",
      "/login" in where(client.get("/login/mfa")))

client = app.test_client()
client.set_cookie("session", "forged-cookie")
check("A forged cookie cannot jump to the code step",
      "/login" in where(client.get("/login/mfa")))

print("\nAUDIT TRAIL")
c = db()
actions = [r["action"] for r in c.execute("SELECT action FROM audit_logs")]
ok, bad_id, message = verify_chain(c)
c.close()
for wanted in ("Password accepted, waiting for MFA code", "MFA enrolled",
               "Logged in (password + MFA)", "Failed MFA code"):
    check(f"The log contains: {wanted}", wanted in actions)
check(f"The log chain is still intact ({message})", ok)

passed = sum(results)
print("-" * 70)
print(f"{passed} of {len(results)} checks passed.")
shutil.rmtree(tmp_dir, ignore_errors=True)
sys.exit(0 if passed == len(results) else 1)
