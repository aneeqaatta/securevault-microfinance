"""Shows that the audit chain detects tampering.

  python tamper_demo.py          tries 4 attacks on a COPY of the database
  python tamper_demo.py --live   edits one entry in the REAL database (live demo)
  python tamper_demo.py --undo   puts that entry back
"""
import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

import database
from audit_chain import verify_chain

BACKUP = Path(database.DB_PATH).parent / "tamper_backup.json"


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def fresh_copy():
    path = Path(tempfile.mkdtemp()) / "copy.db"
    shutil.copy(database.DB_PATH, path)
    return path


def report(title, path):
    conn = connect(path)
    ok, bad_id, message = verify_chain(conn)
    conn.close()
    result = "NOT detected" if ok else f"DETECTED at entry #{bad_id}"
    print(f"{title:<55} -> {result}")


def run_attacks():
    print("Attacks on a COPY of the audit log (your real data is untouched)\n")

    # Attack 1: change the text of an entry.
    path = fresh_copy()
    conn = connect(path)
    conn.execute("UPDATE audit_logs SET action = 'Rejected loan #1002' WHERE id = 3")
    conn.commit()
    conn.close()
    report("1. Edit the text of entry 3", path)

    # Attack 2: delete an entry from the middle.
    path = fresh_copy()
    conn = connect(path)
    conn.execute("DELETE FROM audit_logs WHERE id = 3")
    conn.commit()
    conn.close()
    report("2. Delete entry 3", path)

    # Attack 3: edit an entry AND recompute its hash with plain SHA-256,
    # also patching the next entry's link. The attacker has no key.
    path = fresh_copy()
    conn = connect(path)
    row = conn.execute("SELECT * FROM audit_logs WHERE id = 3").fetchone()
    new_action = "Rejected loan #1002"
    message = json.dumps(
        [row["prev_hash"], row["created_at"], row["username"], row["role"], new_action]
    ).encode("utf-8")
    forged = hashlib.sha256(message).hexdigest()
    conn.execute(
        "UPDATE audit_logs SET action = ?, entry_hash = ? WHERE id = 3",
        (new_action, forged),
    )
    conn.execute("UPDATE audit_logs SET prev_hash = ? WHERE id = 4", (forged,))
    conn.commit()
    conn.close()
    report("3. Edit entry 3 and forge its hash (no key)", path)

    # Attack 4: delete the NEWEST entry. Nothing after it points back.
    path = fresh_copy()
    conn = connect(path)
    conn.execute("DELETE FROM audit_logs WHERE id = (SELECT MAX(id) FROM audit_logs)")
    conn.commit()
    conn.close()
    report("4. Delete the newest entry", path)

    print(
        "\nAttack 4 is a known limit of any hash chain: with nothing after the\n"
        "deleted entry, nothing is left to disagree. Mitigation (not built yet):\n"
        "keep a copy of the latest hash somewhere an attacker cannot reach."
    )


def live():
    if BACKUP.exists():
        print("A tampered entry is already in place. Run --undo first.")
        return
    conn = connect(database.DB_PATH)
    row = conn.execute("SELECT id, action FROM audit_logs WHERE id = 3").fetchone()
    BACKUP.write_text(json.dumps({"id": row["id"], "action": row["action"]}))
    conn.execute(
        "UPDATE audit_logs SET action = 'Rejected loan #1002' WHERE id = 3"
    )
    conn.commit()
    conn.close()
    print("Entry 3 in the REAL database has been altered.")
    print("Refresh the Audit Logs page, or run: python audit_chain.py")
    print("Put it back with: python tamper_demo.py --undo")


def undo():
    if not BACKUP.exists():
        print("Nothing to undo.")
        return
    saved = json.loads(BACKUP.read_text())
    conn = connect(database.DB_PATH)
    conn.execute(
        "UPDATE audit_logs SET action = ? WHERE id = ?",
        (saved["action"], saved["id"]),
    )
    conn.commit()
    conn.close()
    BACKUP.unlink()
    print("Entry restored. Run: python audit_chain.py")


if __name__ == "__main__":
    if "--live" in sys.argv:
        live()
    elif "--undo" in sys.argv:
        undo()
    else:
        run_attacks()