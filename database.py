"""SQLite helpers and table creation."""
import os
import sqlite3

from werkzeug.security import generate_password_hash

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_id TEXT UNIQUE NOT NULL,
    student_name TEXT NOT NULL,
    course TEXT NOT NULL,
    passing_year INTEGER NOT NULL,
    file_name TEXT NOT NULL,
    doc_hash TEXT UNIQUE NOT NULL,      -- SHA-256 of the PDF
    signature TEXT NOT NULL,            -- RSA-PSS signature (base64)
    prev_hash TEXT NOT NULL,            -- record_hash of the previous row
    record_hash TEXT NOT NULL,          -- hash-chain value of this row
    issued_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',   -- ACTIVE or REVOKED
    revoked_at TEXT,
    revoke_reason TEXT
);

CREATE TABLE IF NOT EXISTS verification_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_id TEXT NOT NULL,
    result TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    ip_address TEXT
);
"""


def get_conn():
    os.makedirs(config.INSTANCE_DIR, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    try:
        conn.executescript(SCHEMA)
        if conn.execute("SELECT COUNT(*) FROM admins").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                (config.DEFAULT_ADMIN_USERNAME,
                 generate_password_hash(config.DEFAULT_ADMIN_PASSWORD)),
            )
        conn.commit()
    finally:
        conn.close()
