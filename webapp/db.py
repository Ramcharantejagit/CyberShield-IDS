"""SQLite database access, schema and default-admin creation."""
import os
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    email         TEXT UNIQUE,
    username      TEXT UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user'    CHECK (role IN ('user', 'admin')),
    status        TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    created_at    TEXT NOT NULL,
    reviewed_at   TEXT,
    last_login    TEXT
);
CREATE TABLE IF NOT EXISTS analyses (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at    TEXT NOT NULL,
    mode          TEXT NOT NULL CHECK (mode IN ('single', 'batch')),
    source        TEXT NOT NULL,
    n_flows       INTEGER NOT NULL,
    n_attacks     INTEGER NOT NULL,
    top_category  TEXT NOT NULL,
    confidence    REAL,
    accuracy      REAL,
    summary_json  TEXT NOT NULL,
    result_file   TEXT
);
CREATE TABLE IF NOT EXISTS activity_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    details    TEXT,
    ip         TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analyses_user ON analyses(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_activity_time ON activity_log(created_at);
"""

DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "Admin@123"


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path):
    """Create tables and the default admin account (idempotent)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    exists = con.execute("SELECT 1 FROM users WHERE role = 'admin' AND username = ?",
                         (DEFAULT_ADMIN_USERNAME,)).fetchone()
    if not exists:
        con.execute(
            "INSERT INTO users (name, username, password_hash, role, status, created_at) "
            "VALUES (?, ?, ?, 'admin', 'APPROVED', ?)",
            ("Administrator", DEFAULT_ADMIN_USERNAME, generate_password_hash(DEFAULT_ADMIN_PASSWORD), now()))
    con.commit()
    con.close()


def log_activity(action, details="", user=None, actor=None):
    from flask import request
    db = get_db()
    db.execute(
        "INSERT INTO activity_log (user_id, actor, action, details, ip, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (user["id"] if user else None,
         actor or (user["email"] or user["username"] if user else "anonymous"),
         action, details[:500], request.remote_addr, now()))
    db.commit()
