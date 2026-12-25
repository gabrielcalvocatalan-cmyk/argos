"""SQLite alert store."""

import json
import os
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, rule TEXT NOT NULL, title TEXT NOT NULL,
  severity TEXT NOT NULL, tactic TEXT NOT NULL, technique TEXT NOT NULL,
  pid INTEGER, uid INTEGER, exe TEXT, args TEXT, detail TEXT, lineage TEXT, action TEXT
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
"""
COLUMNS = ("ts", "rule", "title", "severity", "tactic", "technique", "pid", "uid",
           "exe", "args", "detail", "lineage", "action")


class Store:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        # Command lines contain secrets: owner-only from the first byte.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def add(self, alert):
        row = alert.to_dict()
        row["lineage"] = json.dumps(row["lineage"])
        marks = ",".join("?" * len(COLUMNS))
        with self.db:
            self.db.execute(f"INSERT INTO alerts ({','.join(COLUMNS)}) VALUES ({marks})",
                            [row[c] for c in COLUMNS])

    def latest(self, limit=500):
        cursor = self.db.execute(
            f"SELECT id,{','.join(COLUMNS)} FROM alerts ORDER BY ts DESC LIMIT ?", (limit,))
        names = [c[0] for c in cursor.description]
        rows = [dict(zip(names, r)) for r in cursor]
        for row in rows:
            row["lineage"] = json.loads(row["lineage"])
        return rows
