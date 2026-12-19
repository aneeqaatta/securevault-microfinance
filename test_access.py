"""Checks every role against every page and compares with what SHOULD happen.

Runs on a temporary copy of the database, so real data is never touched.
Usage:  python test_access.py
"""
import shutil
import sys
import tempfile
from pathlib import Path

import database

# Point the app at a throwaway copy of the database BEFORE importing it.
tmp_dir = tempfile.mkdtemp()
tmp_db = Path(tmp_dir) / "test.db"
shutil.copy(database.DB_PATH, tmp_db)
database.DB_PATH = tmp_db

from app import app  # noqa: E402  (must come after the line above)

# What each request means
REQUESTS = [
    ("GET",  "/customers"),
    ("GET",  "/customers/C-0002"),
    ("GET",  "/loans"),
    ("GET",  "/audit"),
    ("GET",  "/users"),
    ("GET",  "/my-account"),
    ("POST", "/loans/1001/decision"),
]

# Expected HTTP status, in the same order as REQUESTS.
#   200 = allowed, 302 = redirected (login page, or after a successful action),
#   403 = access denied
EXPECTED = {
    None:               [302, 302, 302, 302, 302, 302, 302],   # not logged in
    "ayesha.khan":      [403, 403, 403, 403, 403, 200, 403],   # Customer
    "officer.ahmed":    [200, 200, 200, 403, 403, 403, 302],   # Loan Officer
    "auditor.sara":     [200, 200, 200, 200, 403, 403, 403],   # Auditor
    "admin.bilal":      [403, 403, 403, 200, 200, 403, 403],   # IT Administrator
}

LABELS = {
    None: "Not logged in",
    "ayesha.khan": "Customer",
    "officer.ahmed": "Loan Officer",
    "auditor.sara": "Auditor",
    "admin.bilal": "IT Administrator",
}


def client_for(username):
    """A pretend browser, signed in as this user (or not signed in)."""
    client = app.test_client()
    if username is None:
        return client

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


def send(client, method, path):
    if method == "POST":
        return client.post(path, data={"decision": "Approved"})
    return client.get(path)


def main():
    failures = 0
    total = 0

    print(f"{'Who':<18}{'Request':<30}{'Expected':<10}{'Got':<6}Result")
    print("-" * 70)

    for username, expected_list in EXPECTED.items():
        client = client_for(username)
        for (method, path), expected in zip(REQUESTS, expected_list):
            got = send(client, method, path).status_code
            ok = got == expected
            total += 1
            failures += 0 if ok else 1
            print(f"{LABELS[username]:<18}{method + ' ' + path:<30}"
                  f"{expected:<10}{got:<6}{'PASS' if ok else 'FAIL  <<<'}")
        print()

    # Adverse condition: a forged session cookie must be rejected.
    forged = app.test_client()
    forged.set_cookie("session", "tampered-cookie-value")
    got = forged.get("/customers").status_code
    ok = got == 302
    total += 1
    failures += 0 if ok else 1
    print(f"{'Forged cookie':<18}{'GET /customers':<30}{302:<10}{got:<6}"
          f"{'PASS' if ok else 'FAIL  <<<'}")

    print("-" * 70)
    print(f"{total - failures} of {total} checks passed.")

    shutil.rmtree(tmp_dir, ignore_errors=True)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()