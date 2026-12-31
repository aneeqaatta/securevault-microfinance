"""Checks that CNIC and income are encrypted at rest, that duplicate CNICs are
refused, that data is shown only to the right roles, and that tampering with stored
ciphertext is detected without crashing.

Runs on a temporary copy of the database, so real data is never touched.
Usage:  python test_encryption.py
"""
import base64
import hashlib
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

import database

# Point the app at a throwaway copy of the database BEFORE importing it.
if not Path(database.DB_PATH).exists():
    sys.exit("There is no database yet. Run  python seed.py  first.")

tmp_dir = tempfile.mkdtemp()
tmp_db = Path(tmp_dir) / "test.db"
shutil.copy(database.DB_PATH, tmp_db)
database.DB_PATH = tmp_db

# This test needs the seeded customers and staff accounts. With an empty database
# several checks would pass without checking anything, so stop with a clear message.
try:
    _probe = sqlite3.connect(tmp_db)
    _customers = _probe.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
    _users = _probe.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    _probe.execute("SELECT national_id_fp FROM customers LIMIT 1")
    _probe.close()
except sqlite3.OperationalError:
    shutil.rmtree(tmp_dir, ignore_errors=True)
    sys.exit("The database has the old structure. Run  python seed.py  to rebuild it.")
if _customers == 0 or _users == 0:
    shutil.rmtree(tmp_dir, ignore_errors=True)
    sys.exit(
        f"The database is empty (customers: {_customers}, users: {_users}).\n"
        "Run  python seed.py  first. It must end by printing the DEMO LOGINS list.\n"
        "If it prints an error instead, that error is the real problem."
    )

from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

import crypto_utils  # noqa: E402
from app import app  # noqa: E402
from audit_chain import verify_chain  # noqa: E402
from crypto_utils import (  # noqa: E402
    cnic_fingerprint, decrypt_field, encrypt_field, field_context, mask_national_id,
)
from customer_store import (  # noqa: E402
    DuplicateCnicError, InvalidCnicError, add_customer,
)
from seed import CUSTOMERS  # noqa: E402

FULL_ID = "61101-5550001-1"          # customer C-0001 (made-up number)
MASKED_ID = mask_national_id(FULL_ID)

results = []


def check(label, condition):
    results.append(bool(condition))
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


def customer_count():
    conn = raw_db()
    n = conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
    conn.close()
    return n


print("THE CIPHER (AES-256-GCM)")
ctx = field_context("C-0001", "national_id")
token = encrypt_field(FULL_ID, ctx)
check("Round trip: decrypting gives back the original CNIC",
      decrypt_field(token, ctx) == FULL_ID)
check("The data key is 256 bits", len(crypto_utils._load_key()) == 32)
raw = base64.urlsafe_b64decode(token)
check("Stored layout is GCM: 12-byte nonce + data + 16-byte authentication tag",
      len(raw) == 12 + len(FULL_ID) + 16)
check("Encrypting the same CNIC twice gives different ciphertext (fresh nonce)",
      encrypt_field(FULL_ID, ctx) != token)
other_key = AESGCM(AESGCM.generate_key(bit_length=256))
try:
    decrypt_field(token, ctx, other_key)
    wrong_key_refused = False
except InvalidTag:
    wrong_key_refused = True
check("The wrong key cannot decrypt", wrong_key_refused)
try:
    decrypt_field(token, field_context("C-0002", "national_id"))
    wrong_context_refused = False
except InvalidTag:
    wrong_context_refused = True
check("The wrong customer or field label cannot decrypt", wrong_context_refused)
check("Masking keeps only the last digit", MASKED_ID == "*****-*******-1")

print("\nDATA AT REST")
file_bytes = tmp_db.read_bytes()
leaked = [c[6] for c in CUSTOMERS if c[6].encode() in file_bytes]
check("No plain-text national ID appears anywhere in the database file", not leaked)
digits_leaked = [c[6] for c in CUSTOMERS if c[6].replace("-", "").encode() in file_bytes]
check("The ID digits without dashes do not appear either", not digits_leaked)

conn = raw_db()
rows = conn.execute(
    "SELECT id, national_id_enc, monthly_income_enc FROM customers"
).fetchall()
seeded = {c[0]: (c[5], c[6]) for c in CUSTOMERS}
# Customers you added yourself (not in seed.py) are checked for being ciphertext too,
# but only the seeded ones have a known value to compare with.
known = [r for r in rows if r["id"] in seeded]
check("Every stored CNIC is ciphertext that decrypts to the seeded CNIC",
      len(known) == len(CUSTOMERS)
      and all(decrypt_field(r["national_id_enc"], field_context(r["id"], "national_id"))
              == seeded[r["id"]][1] for r in known))
check("Every stored income is ciphertext, not a plain number",
      all(not r["monthly_income_enc"].isdigit() for r in rows)
      and all(int(decrypt_field(r["monthly_income_enc"],
                                field_context(r["id"], "monthly_income")))
              == seeded[r["id"]][0] for r in known))
conn.close()

print("\nCNIC FINGERPRINT (duplicate detection)")
conn = raw_db()
fps = [r[0] for r in conn.execute("SELECT national_id_fp FROM customers")]
conn.close()
check("Every customer has a 64-character fingerprint", all(len(f) == 64 for f in fps))
check("All fingerprints are different", len(set(fps)) == len(fps))
check("A fingerprint is not the CNIC and not a plain SHA-256 of it",
      all(c[6].replace("-", "") not in f for c in CUSTOMERS for f in fps)
      and hashlib.sha256(b"6110155500011").hexdigest() not in fps)
check("The same CNIC gives the same fingerprint however it is typed",
      cnic_fingerprint("61101-5550001-1") == cnic_fingerprint("6110155500011")
      == cnic_fingerprint("61101 5550001 1"))
check("A different CNIC gives a different fingerprint",
      cnic_fingerprint("61101-5550001-1") != cnic_fingerprint("61101-5550002-3"))
check("A different key gives a different fingerprint (it is keyed)",
      cnic_fingerprint("61101-5550001-1", key=b"k" * 32) != cnic_fingerprint("61101-5550001-1"))

print("\nSTORING A NEW CUSTOMER (add_customer)")
before = customer_count()
conn = database.get_db()
add_customer(conn, "C-0900", "New Person", "new.person@example.com",
             "0300-9999999", "Multan", 70000, "35201-5559999-1")
conn.commit()
conn.close()
check("A valid new customer is stored", customer_count() == before + 1)
status, html = page("officer.ahmed", "/customers/C-0900")
check("...and the loan officer can read the full CNIC back", "35201-5559999-1" in html)
status, html = page("auditor.sara", "/customers/C-0900")
check("...while the auditor sees it masked", "*****-*******-1" in html and "35201-5559999-1" not in html)
check("...and the new CNIC is not in the database file as text",
      b"35201-5559999-1" not in tmp_db.read_bytes()
      and b"3520155599991" not in tmp_db.read_bytes())

for label, same_cnic in (("the same CNIC", "61101-5550001-1"),
                         ("the same CNIC typed without dashes", "6110155500011"),
                         ("the same CNIC typed with spaces", "61101 5550001 1")):
    conn = database.get_db()
    try:
        add_customer(conn, "C-0901", "Copycat", "copy@example.com",
                     "0300-1111111", "Lahore", 50000, same_cnic)
        refused = False
    except DuplicateCnicError:
        refused = True
    conn.rollback()
    conn.close()
    check(f"Duplicate refused: {label}", refused)
check("Refused duplicates left nothing behind", customer_count() == before + 1)

for label, bad in (("letters", "AAAAA-BBBBBBB-C"), ("12 digits", "61101-555000-1"),
                   ("14 digits", "61101-55500011-1"), ("empty", ""), ("text", "hello")):
    conn = database.get_db()
    try:
        add_customer(conn, "C-0902", "Bad", "bad@example.com",
                     "0300-2222222", "Lahore", 50000, bad)
        refused = False
    except InvalidCnicError:
        refused = True
    conn.rollback()
    conn.close()
    check(f"Invalid CNIC refused: {label}", refused)
check("Refused CNICs left nothing behind", customer_count() == before + 1)

conn = raw_db()
try:
    conn.execute(
        "INSERT INTO customers (id, name, email, phone, city, national_id_enc, "
        "national_id_fp, monthly_income_enc) VALUES ('C-0903','X','x@example.com',"
        "'0','L','a',?,'b')", (fps[0],))
    db_refused = False
except sqlite3.IntegrityError:
    db_refused = True
conn.close()
check("The database itself refuses a duplicate fingerprint (backstop)", db_refused)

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
