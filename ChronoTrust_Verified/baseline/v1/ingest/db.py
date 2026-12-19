"""SQLite database initialization and schema helpers."""

from __future__ import annotations

import sqlite3
from pathlib import Path


def init_db(db_path: str | Path, schema_path: str | Path = "schema.sql", reset: bool = True) -> sqlite3.Connection:
    """Create/open the ChronoTrust SQLite database initialized with schema.sql."""
    db_p = Path(db_path)
    db_p.parent.mkdir(parents=True, exist_ok=True)
    if reset and db_p.exists():
        db_p.unlink()

    schema_sql = Path(schema_path).read_text(encoding="utf-8")
    conn = sqlite3.connect(str(db_p))
    conn.row_factory = sqlite3.Row
    conn.executescript(schema_sql)
    conn.commit()
    return conn
