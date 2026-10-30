"""SQLite access layer. Every statement is parameterised - never build SQL from user input."""
import sqlite3
from pathlib import Path

from .config import ROOT

SCHEMA_FILE = ROOT / "database" / "schema.sql"


class DB:
    """Thin wrapper returning plain dicts."""

    def __init__(self, conn):
        self.conn = conn

    def all(self, sql, params=()):
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row else None

    def val(self, sql, params=(), default=None):
        row = self.conn.execute(sql, params).fetchone()
        return row[0] if row and row[0] is not None else default

    def run(self, sql, params=()):
        return self.conn.execute(sql, params)

    def many(self, sql, rows):
        return self.conn.executemany(sql, rows)

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def close(self):
        self.conn.close()


def connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return DB(conn)


def init_schema(db):
    db.conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
    db.commit()


def drop_all(db):
    db.conn.execute("PRAGMA foreign_keys = OFF")
    for (name,) in db.conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall():
        db.conn.execute(f'DROP TABLE IF EXISTS "{name}"')  # names come from sqlite_master, not user input
    db.conn.execute("PRAGMA foreign_keys = ON")
    db.commit()


# ---- Flask integration ------------------------------------------------------
def get_db():
    from flask import current_app, g
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(exc=None):
    from flask import g
    db = g.pop("db", None)
    if db is not None:
        if exc:
            db.rollback()
        db.close()
