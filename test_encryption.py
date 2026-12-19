"""Checks that sensitive data is encrypted at rest, shown only to the right
roles, and that tampering with stored ciphertext is detected without crashing.

Runs on a temporary copy of the database, so real data is never touched.
Usage:  python test_encryption.py
"""
import base64
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

import database

# Point the app at a throwaway copy of the database BEFORE importing it.
tmp_dir = tempfile.mkdtemp()
tmp_db = Path(tmp_dir) / "test.db"
shutil.copy(database.DB_PATH, tmp_db)
database.DB_PATH = tmp_db

from app import app  # noqa: E402
from audit_chain import verify_chain  # noqa: E402
from crypto_utils import mask_national_id  # noqa: E402
from seed import CUSTOMERS  # noqa: E402

FULL_ID = "61101-5550001-1"          # customer C-0001 (made-up number)
MASKED_ID = mask_national_id(FULL_ID)

results = []


def check(label, condition):
    results.append(condition)
    print(f"{'PASS' if condition else 'FAIL  <<<'}  {label}")


def client_for(username):
    client = app.test_client()
    conn = database.get_db()
    user = conn.execute(
        "SELECT id, username, role, customer_id FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    conn.close()
    with client.session_transaction() as sess:
        sess["user_id"] = user["id"]
        sess["username"] = user["username"]
        sess["role"] = user["role"]
        sess["customer_id"] = user["customer_id"]
    return client


def page(username, path):
    response = client_for(username).get(path)
    return response.status_code, response.get_data(as_text=True)


def raw_db():
    conn = sqlite3.connect(tmp_db)
    conn.row_factory = sqlite3.Row
    return conn


def audit_actions():
    conn = raw_db()
    rows = [r["action"] for r in conn.execute("SELECT action FROM audit_logs")]
    conn.close()
    return rows


print("DATA AT REST")
file_bytes = tmp_db.read_bytes()
leaked = [c[6] for c in CUSTOMERS if c[6].encode() in file_bytes]
check("No plain-text national ID appears anywhere in the database file", not leaked)

print("\nWHO SEES WHAT")
status, html = page("officer.ahmed", "/customers/C-0001")
check("Loan officer sees the full national ID", status == 200 and FULL_ID in html)
check("Loan officer sees the income", "85,000" in html)

status, html = page("auditor.sara", "/customers/C-0001")
check("Auditor sees the ID masked, not in full",
      status == 200 and MASKED_ID in html and FULL_ID not in html)
check("Auditor sees the income (needed to review decisions)", "85,000" in html)

status, html = page("ayesha.khan", "/my-account")
check("Customer sees their own full ID", status == 200 and FULL_ID in html)

status, html = page("admin.bilal", "/customers/C-0001")
check("IT administrator is refused and sees no ID",
      status == 403 and FULL_ID not in html)

status, html = page("officer.ahmed", "/customers")
check("The customer list shows no ID numbers and no incomes",
      status == 200 and "5550001" not in html and "85,000" not in html)

actions = audit_actions()
check("The log records that the officer saw the full ID",
      "Viewed customer record C-0001 (full ID)" in actions)
check("The log records that the auditor saw it masked",
      "Viewed customer record C-0001 (ID masked)" in actions)

print("\nADVERSE CONDITIONS")
conn = raw_db()
original = conn.execute(
    "SELECT national_id_enc FROM customers WHERE id = 'C-0001'"
).fetchone()[0]
other = conn.execute(
    "SELECT national_id_enc FROM customers WHERE id = 'C-0002'"
).fetchone()[0]

# 1. Someone flips one bit of the stored ciphertext.
damaged = bytearray(base64.urlsafe_b64decode(original))
damaged[20] ^= 1
conn.execute(
    "UPDATE customers SET national_id_enc = ? WHERE id = 'C-0001'",
    (base64.urlsafe_b64encode(bytes(damaged)).decode(),),
)
conn.commit()
status, html = page("officer.ahmed", "/customers/C-0001")
check("Altered ciphertext: page still loads (no crash)", status == 200)
check("Altered ciphertext: warning shown, no ID shown",
      "could not be verified" in html and FULL_ID not in html)
check("Altered ciphertext: failure recorded in the audit log",
      any("Decryption check FAILED for customer C-0001" in a for a in audit_actions()))

# 2. Someone copies another customer's encrypted ID into this record.
conn.execute(
    "UPDATE customers SET national_id_enc = ? WHERE id = 'C-0001'", (other,)
)
conn.commit()
status, html = page("officer.ahmed", "/customers/C-0001")
check("Value moved from another customer: detected",
      status == 200 and "could not be verified" in html)

# Put the real value back.
conn.execute(
    "UPDATE customers SET national_id_enc = ? WHERE id = 'C-0001'", (original,)
)
conn.commit()
status, html = page("officer.ahmed", "/customers/C-0001")
check("Original value restored: shows normally again", FULL_ID in html)

ok, bad_id, message = verify_chain(conn)
check(f"Audit log chain still intact after all of this ({message})", ok)
conn.close()

passed = sum(results)
print("-" * 70)
print(f"{passed} of {len(results)} checks passed.")

shutil.rmtree(tmp_dir, ignore_errors=True)
sys.exit(0 if passed == len(results) else 1)