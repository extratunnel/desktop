# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""SQLite storage. Everything that holds real values is encrypted at rest."""
from __future__ import annotations

import json
import sqlite3
import threading
import time

from .config import home

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, pw TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member', created INTEGER NOT NULL, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(
  id_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, ua TEXT);
CREATE TABLE IF NOT EXISTS invites(
  code_hash TEXT PRIMARY KEY, email TEXT, role TEXT NOT NULL, created INTEGER NOT NULL, used_by TEXT);
CREATE TABLE IF NOT EXISTS tokens(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
  prefix TEXT NOT NULL, profile TEXT NOT NULL DEFAULT 'agent', created INTEGER NOT NULL,
  last_used INTEGER, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS conversations(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, title TEXT NOT NULL, model TEXT, created INTEGER NOT NULL,
  updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages(
  id TEXT PRIMARY KEY, conv_id TEXT NOT NULL, role TEXT NOT NULL, content BLOB NOT NULL, outbound BLOB,
  meta TEXT, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS messages_conv ON messages(conv_id, created);
CREATE TABLE IF NOT EXISTS vault(
  scope TEXT NOT NULL, handle TEXT NOT NULL, type TEXT NOT NULL, body BLOB NOT NULL, created INTEGER NOT NULL,
  PRIMARY KEY(scope, handle));
CREATE TABLE IF NOT EXISTS receipts(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, ts INTEGER NOT NULL, user_id TEXT,
  surface TEXT NOT NULL, verdict TEXT NOT NULL, body TEXT NOT NULL, hash TEXT NOT NULL, sig TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS receipts_user ON receipts(user_id, seq);
CREATE TABLE IF NOT EXISTS files(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, size INTEGER NOT NULL,
  body BLOB NOT NULL, shape TEXT, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS receipt_items(receipt_id TEXT PRIMARY KEY, scope TEXT NOT NULL, handles TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS threads(key TEXT PRIMARY KEY, value TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user_id TEXT, kind TEXT NOT NULL, detail TEXT);
"""


class Store:
    def __init__(self, path=None):
        self.path = str(path or (home() / "extratunnel.db"))
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(SCHEMA)

    # --- helpers --------------------------------------------------------------
    def run(self, sql, args=()):
        with self._lock:
            return self._db.execute(sql, args)

    def one(self, sql, args=()):
        with self._lock:
            row = self._db.execute(sql, args).fetchone()
        return dict(row) if row else None

    def all(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def transaction(self):
        return _Tx(self)

    # --- settings -------------------------------------------------------------
    def get_setting(self, key, default=None):
        row = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    def set_setting(self, key, value):
        self.run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, json.dumps(value)))

    # --- events ---------------------------------------------------------------
    def event(self, kind, user_id=None, **detail):
        self.run("INSERT INTO events(ts,user_id,kind,detail) VALUES(?,?,?,?)",
                 (int(time.time()), user_id, kind, json.dumps(detail) if detail else None))
        hook = getattr(self, "on_event", None)        # outbound events (destinations.py)
        if hook is not None:
            try:
                hook(kind, user_id, detail)
            except Exception:
                pass

    def close(self):
        with self._lock:
            self._db.close()


class _Tx:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        self.store._lock.acquire()
        self.store._db.execute("BEGIN IMMEDIATE")
        return self.store

    def __exit__(self, exc_type, exc, tb):
        try:
            self.store._db.execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            self.store._lock.release()
        return False
