import secrets

from werkzeug.security import generate_password_hash

from audit_chain import add_entry
from crypto_utils import encrypt_field, field_context
from database import get_db, init_db

# (id, name, email, phone, city, monthly_income, national_id)
# All values are made up. The ID numbers are NOT real CNICs.
CUSTOMERS = [
    ("C-0001", "Ayesha Khan",   "ayesha.khan@example.com",   "0300-1234501", "Rawalpindi", 85000,  "61101-5550001-1"),
    ("C-0002", "Usman Tariq",   "usman.tariq@example.com",   "0300-1234502", "Islamabad",  120000, "61101-5550002-3"),
    ("C-0003", "Fatima Noor",   "fatima.noor@example.com",   "0300-1234503", "Lahore",     64000,  "35202-5550003-5"),
    ("C-0004", "Hamza Malik",   "hamza.malik@example.com",   "0300-1234504", "Karachi",    97000,  "42101-5550004-7"),
    ("C-0005", "Zainab Raza",   "zainab.raza@example.com",   "0300-1234505", "Peshawar",   52000,  "17301-5550005-9"),
    ("C-0006", "Bilal Hussain", "bilal.hussain@example.com", "0300-1234506", "Islamabad",  110000, "61101-5550006-2"),
    ("C-0007", "Hira Siddiqui", "hira.siddiqui@example.com", "0300-1234507", "Lahore",     73000,  "35202-5550007-4"),
    ("C-0008", "Imran Shah",    "imran.shah@example.com",    "0300-1234508", "Rawalpindi", 58000,  "61101-5550008-6"),
]

# (username, full_name, role, status, customer_id)
# No passwords here: seed() generates random ones and stores only the hashes.
USERS = [
    ("officer.ahmed",  "Ahmed Raza",    "Loan Officer",     "Active",   None),
    ("officer.ali",    "Ali Hassan",    "Loan Officer",     "Active",   None),
    ("officer.kamran", "Kamran Yousaf", "Loan Officer",     "Disabled", None),
    ("auditor.sara",   "Sara Iqbal",    "Auditor",          "Active",   None),
    ("admin.bilal",    "Bilal Qureshi", "IT Administrator", "Active",   None),
    ("ayesha.khan",    "Ayesha Khan",   "Customer",         "Active",   "C-0001"),
]

# (id, customer_id, amount, purpose, applied_on, status, decided_by, decided_on)
# decided_by is a user id: 1 = officer.ahmed, 2 = officer.ali
LOANS = [
    (1001, "C-0001", 150000, "Small business stock", "2026-11-20", "Pending",  None, None),
    (1002, "C-0002", 300000, "Shop renovation",      "2026-11-18", "Approved", 1, "2026-12-01"),
    (1003, "C-0003", 80000,  "Tailoring equipment",  "2026-11-22", "Pending",  None, None),
    (1004, "C-0004", 200000, "Vehicle repair",       "2026-11-15", "Rejected", 2, "2026-12-01"),
    (1005, "C-0005", 50000,  "Tuition fees",         "2026-11-25", "Pending",  None, None),
    (1006, "C-0006", 250000, "Inventory purchase",   "2026-11-10", "Approved", 1, "2026-11-30"),
    (1007, "C-0007", 120000, "Home appliances",      "2026-11-27", "Pending",  None, None),
    (1008, "C-0001", 60000,  "Medical expenses",     "2026-10-30", "Approved", 2, "2026-11-29"),
]

# (created_at, username, role, action)
AUDIT_LOGS = [
    ("2026-11-29 11:05:00", "officer.ali",   "Loan Officer",     "Approved loan #1008"),
    ("2026-11-30 15:12:00", "officer.ahmed", "Loan Officer",     "Approved loan #1006"),
    ("2026-11-30 16:30:00", "admin.bilal",   "IT Administrator", "Created user account officer.kamran"),
    ("2026-12-01 08:58:00", "auditor.sara",  "Auditor",          "Viewed customer record C-0001"),
    ("2026-12-01 09:15:00", "officer.ali",   "Loan Officer",     "Rejected loan #1004"),
    ("2026-12-01 09:42:00", "officer.ahmed", "Loan Officer",     "Approved loan #1002"),
]


def seed():
    init_db()  # start from a clean, empty database
    conn = get_db()

    # Sensitive fields are encrypted before they ever reach the database.
    customer_rows = []
    for cid, name, email, phone, city, income, national_id in CUSTOMERS:
        customer_rows.append((
            cid, name, email, phone, city,
            encrypt_field(national_id, field_context(cid, "national_id")),
            encrypt_field(str(income), field_context(cid, "monthly_income")),
        ))
    conn.executemany(
        "INSERT INTO customers (id, name, email, phone, city, "
        "national_id_enc, monthly_income_enc) VALUES (?, ?, ?, ?, ?, ?, ?)",
        customer_rows,
    )

    # Give every account a random password, but store only its hash.
    credentials = []
    user_rows = []
    for username, full_name, role, status, customer_id in USERS:
        password = secrets.token_urlsafe(9)
        credentials.append((username, role, password))
        user_rows.append((
            username, full_name, role, status,
            generate_password_hash(password), customer_id,
        ))

    conn.executemany(
        "INSERT INTO users (username, full_name, role, status, "
        "password_hash, customer_id) VALUES (?, ?, ?, ?, ?, ?)",
        user_rows,
    )
    conn.executemany(
        "INSERT INTO loans (id, customer_id, amount, purpose, applied_on, "
        "status, decided_by, decided_on) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        LOANS,
    )

    # The starting log entries go through the hash chain too.
    for created_at, username, role, action in AUDIT_LOGS:
        add_entry(conn, username, role, action, created_at)

    conn.commit()

    for table in ("customers", "users", "loans", "audit_logs"):
        count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        print(f"{table}: {count} rows")

    conn.close()

    print("\nDEMO LOGINS (shown once and never stored. Copy them now):")
    for username, role, password in credentials:
        print(f"  {username:<16} {role:<17} {password}")


if __name__ == "__main__":
    seed()