"""SQLite datastore for VulnTrack (stdlib only)."""
import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    criticality INTEGER NOT NULL DEFAULT 3,   -- 1 (low) .. 5 (crown jewel)
    internet_exposed INTEGER NOT NULL DEFAULT 0,
    owner TEXT NOT NULL DEFAULT 'unassigned'
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    asset_id INTEGER NOT NULL,
    cve TEXT,
    title TEXT NOT NULL,
    scanners TEXT NOT NULL DEFAULT '[]',      -- JSON list
    cvss REAL NOT NULL DEFAULT 0,
    epss REAL NOT NULL DEFAULT 0,
    kev INTEGER NOT NULL DEFAULT 0,
    risk REAL NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'low',
    status TEXT NOT NULL DEFAULT 'open',      -- open | in_progress | closed
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    sla_due TEXT NOT NULL,
    closed_at TEXT,
    FOREIGN KEY(asset_id) REFERENCES assets(id)
);

CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL UNIQUE,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    assignee TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    FOREIGN KEY(finding_id) REFERENCES findings(id)
);
"""


def db_path() -> str:
    return os.environ.get("VULNTRACK_DB", "vulntrack.db")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path())
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()
