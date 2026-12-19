"""Tamper-evident audit log.

Every entry stores an HMAC-SHA256 over its own contents plus the hash of the
entry before it. Editing or deleting an old entry breaks the chain, and
without the secret key nobody can recompute valid hashes.
"""
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
KEY_FILE = BASE_DIR / "instance" / "audit_key.txt"
GENESIS = "0" * 64   # "previous hash" of the very first entry


def _load_key():
    """Use the AUDIT_KEY environment variable if set, otherwise create a random
    key once and keep it in instance/ (never in the code, never in the database)."""
    env_key = os.environ.get("AUDIT_KEY")
    if env_key:
        return env_key.encode()

    KEY_FILE.parent.mkdir(exist_ok=True)
    if not KEY_FILE.exists():
        KEY_FILE.write_text(secrets.token_hex(32))
    return KEY_FILE.read_text().strip().encode()


AUDIT_KEY = _load_key()


def _entry_hash(prev_hash, created_at, username, role, action):
    # json.dumps gives one unambiguous encoding, so values can't be shifted
    # between fields to produce the same bytes.
    message = json.dumps(
        [prev_hash, created_at, username, role, action]
    ).encode("utf-8")
    return hmac.new(AUDIT_KEY, message, hashlib.sha256).hexdigest()


def add_entry(conn, username, role, action, created_at=None):
    """Append one entry to the chain. The caller must commit."""
    # Take the write lock BEFORE reading the last hash, so two requests at the
    # same moment cannot both chain onto the same previous entry.
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")

    last = conn.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS

    created_at = created_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry_hash = _entry_hash(prev_hash, created_at, username, role, action)

    conn.execute(
        "INSERT INTO audit_logs "
        "(created_at, username, role, action, prev_hash, entry_hash) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (created_at, username, role, action, prev_hash, entry_hash),
    )


def verify_chain(conn):
    """Check every entry from the start.
    Returns (ok, id_of_first_bad_entry, message)."""
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY id").fetchall()

    expected_prev = GENESIS
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return (False, row["id"],
                    "the chain link is broken (an earlier entry was "
                    "removed, reordered or replaced)")

        recomputed = _entry_hash(
            row["prev_hash"], row["created_at"],
            row["username"], row["role"], row["action"],
        )
        if not hmac.compare_digest(recomputed, row["entry_hash"]):
            return (False, row["id"],
                    "the entry's contents do not match its stored hash")

        expected_prev = row["entry_hash"]

    return True, None, f"All {len(rows)} entries verified"


if __name__ == "__main__":
    from database import get_db

    connection = get_db()
    ok, bad_id, message = verify_chain(connection)
    connection.close()

    if ok:
        print("OK:", message)
    else:
        print(f"TAMPERING DETECTED at entry #{bad_id}: {message}")