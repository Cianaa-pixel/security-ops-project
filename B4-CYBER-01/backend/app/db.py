"""SQLite datastore for ThreatLens (stdlib only, no ORM)."""
import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,            -- ipv4 | domain | sha256 | cve
    value TEXT NOT NULL,
    source TEXT NOT NULL,          -- comma separated feed names
    confidence INTEGER NOT NULL,
    actor TEXT,
    techniques TEXT DEFAULT '[]',  -- JSON list of ATT&CK ids
    stix_id TEXT,
    stix_json TEXT,
    first_seen TEXT NOT NULL,
    UNIQUE(type, value)
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_id INTEGER NOT NULL,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    src_ip TEXT,
    dest TEXT,
    log_time TEXT,
    severity TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    actor TEXT,
    techniques TEXT DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'new',   -- new | investigating | closed
    assignee TEXT,
    resolution TEXT,
    created_at TEXT NOT NULL,
    closed_at TEXT,
    UNIQUE(indicator_id, src_ip, dest)
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def db_path() -> str:
    return os.environ.get("THREATLENS_DB", "threatlens.db")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path())
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()
