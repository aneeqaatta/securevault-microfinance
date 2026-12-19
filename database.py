import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "instance" / "securevault.db"
SCHEMA_PATH = BASE_DIR / "schema.sql"


def get_db():
    """Open a connection to the database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row            # lets us read columns by name
    conn.execute("PRAGMA foreign_keys = ON")  # make SQLite enforce relationships
    return conn


def init_db():
    """Create (or reset) the database using schema.sql."""
    DB_PATH.parent.mkdir(exist_ok=True)       # create the instance/ folder
    conn = get_db()
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()
    print(f"Database created at: {DB_PATH}")


if __name__ == "__main__":
    init_db()