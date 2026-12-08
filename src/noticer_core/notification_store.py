"""Persist one local synthetic delivery, independently of acknowledgement."""

import sqlite3
from contextlib import closing
from pathlib import Path

KEY = "approved-reminder"


def record(path: Path, slot: int) -> bool:
    """Return whether this was the first successful transaction for the reminder."""
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS receipt (key TEXT PRIMARY KEY, slot INTEGER)")
        cursor = db.execute("INSERT OR IGNORE INTO receipt VALUES (?, ?)", (KEY, slot))
        return cursor.rowcount == 1


def delivered_at(path: Path) -> int | None:
    if not path.exists():
        return None
    with closing(sqlite3.connect(path)) as db:
        row = db.execute("SELECT slot FROM receipt WHERE key = ?", (KEY,)).fetchone()
    return None if row is None else row[0]
