"""SQLite storage (assisted boilerplate)."""

import sqlite3
from pathlib import Path

SCHEMA = Path(__file__).resolve().parents[2] / "db" / "schema.sql"


def init_db(path: str | Path = "data/detector.db") -> sqlite3.Connection:
    """Open (or create) the database and make sure every table exists."""
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")  # readers don't block the writer
    conn.executescript(SCHEMA.read_text())
    return conn
