-- SecureVault Micro-Finance database schema.
-- Running this file RESETS the database (it drops tables first).

DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS loans;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS customers;

CREATE TABLE customers (
    id                 TEXT PRIMARY KEY,      -- e.g. 'C-0001'
    name               TEXT NOT NULL,
    email              TEXT NOT NULL UNIQUE,
    phone              TEXT NOT NULL,
    city               TEXT NOT NULL,
    national_id_enc    TEXT NOT NULL,         -- AES-256-GCM, never plain text
    national_id_fp     TEXT NOT NULL UNIQUE   -- keyed fingerprint: finds duplicate CNICs
                       CHECK (length(national_id_fp) = 64),
    monthly_income_enc TEXT NOT NULL          -- AES-256-GCM, never plain text
);

CREATE TABLE users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    full_name       TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN
                    ('Customer', 'Loan Officer', 'Auditor', 'IT Administrator')),
    status          TEXT NOT NULL DEFAULT 'Active'
                    CHECK (status IN ('Active', 'Disabled')),
    password_hash   TEXT,                     -- filled in by seed.py
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,                     -- 'YYYY-MM-DD HH:MM:SS' or NULL
    totp_secret_enc TEXT,                     -- MFA secret, AES-256-GCM encrypted
    mfa_enabled     INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
    last_totp_step  INTEGER NOT NULL DEFAULT 0,  -- newest code already used
    customer_id     TEXT,                     -- only used by Customer accounts
    FOREIGN KEY (customer_id) REFERENCES customers (id)
);

CREATE TABLE loans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id TEXT NOT NULL,
    amount      INTEGER NOT NULL CHECK (amount > 0),
    purpose     TEXT NOT NULL,
    applied_on  TEXT NOT NULL,                -- 'YYYY-MM-DD'
    status      TEXT NOT NULL DEFAULT 'Pending'
                CHECK (status IN ('Pending', 'Approved', 'Rejected')),
    decided_by  INTEGER,                      -- which user made the decision
    decided_on  TEXT,
    FOREIGN KEY (customer_id) REFERENCES customers (id),
    FOREIGN KEY (decided_by)  REFERENCES users (id)
);

CREATE TABLE audit_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,                 -- 'YYYY-MM-DD HH:MM:SS'
    username   TEXT NOT NULL,
    role       TEXT NOT NULL,
    action     TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,                 -- hash of the previous entry
    entry_hash TEXT NOT NULL                  -- keyed hash of this entry + prev_hash
);