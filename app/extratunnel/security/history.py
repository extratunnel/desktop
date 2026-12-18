# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""What the security side remembers, in its own SQLite file next to the gateway's (security.db in the data folder).

Only facts about this computer and its network: check results, scores, what the DNS shield answered, devices
seen on the network, events for the live feed. No page content, no message text, no file content."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scores(ts INTEGER, score INTEGER, passed INTEGER, failed INTEGER, by_cat TEXT);
CREATE TABLE IF NOT EXISTS checks(ts INTEGER, id TEXT, state TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, shield TEXT, kind TEXT, severity TEXT,
                                  title TEXT, detail TEXT, domain TEXT, app TEXT, receipt TEXT);
CREATE TABLE IF NOT EXISTS dns(ts INTEGER, domain TEXT, qtype TEXT, blocked INTEGER, category TEXT, ms REAL);
CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, ip TEXT, vendor TEXT, name TEXT, kind TEXT, first_seen INTEGER,
                                   last_seen INTEGER, network TEXT, trusted INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS gateways(network TEXT, ip TEXT, mac TEXT, first_seen INTEGER, last_seen INTEGER,
                                    PRIMARY KEY(network, ip, mac));
CREATE TABLE IF NOT EXISTS states(ts INTEGER, name TEXT, on_ INTEGER);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX IF NOT EXISTS dns_ts ON dns(ts);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS checks_ts ON checks(ts);
"""
KEEP_DAYS = 400
DNS_KEEP_DAYS = 7          # every name the DNS shield answered: a week, on this computer only (Settings can clear it)


class History:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.listeners = []

    # --- plumbing
    def run(self, sql, args=()):
        with self._lock:
            return self.db.execute(sql, args)

    def all(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        rows = self.all(sql, args)
        return rows[0] if rows else None

    def get(self, key, default=None):
        row = self.one("SELECT v FROM kv WHERE k=?", (key,))
        if not row:
            return default
        try:
            return json.loads(row["v"])
        except ValueError:
            return default

    def put(self, key, value):
        self.run("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, json.dumps(value)))

    # --- writers
    def record_scan(self, score, checks, by_cat):
        now = int(time.time())
        passed = sum(1 for c in checks if c["state"] == "pass")
        failed = sum(1 for c in checks if c["state"] in ("fail", "warn"))
        with self._lock:
            self.db.execute("BEGIN")
            self.db.execute("INSERT INTO scores VALUES(?,?,?,?,?)", (now, score, passed, failed, json.dumps(by_cat)))
            self.db.executemany("INSERT INTO checks VALUES(?,?,?)", [(now, c["id"], c["state"]) for c in checks])
            self.db.execute("COMMIT")

    def event(self, shield, kind, title, severity="info", detail="", domain=None, app=None, receipt=None, ts=None):
        ts = int(ts or time.time())
        cur = self.run("INSERT INTO events(ts,shield,kind,severity,title,detail,domain,app,receipt) VALUES(?,?,?,?,?,?,?,?,?)",
                       (ts, shield, kind, severity, title, detail, domain, app, receipt))
        ev = {"id": cur.lastrowid, "ts": ts, "shield": shield, "kind": kind, "severity": severity, "title": title,
              "detail": detail, "domain": domain, "app": app, "receipt": receipt}
        for fn in list(self.listeners):
            try:
                fn(ev)
            except Exception:
                pass
        return ev

    def dns(self, rows):
        if rows:
            with self._lock:
                self.db.execute("BEGIN")
                try:
                    self.db.executemany("INSERT INTO dns VALUES(?,?,?,?,?,?)", rows)
                finally:
                    self.db.execute("COMMIT")

    def state(self, name, on):
        last = self.one("SELECT on_ FROM states WHERE name=? ORDER BY ts DESC LIMIT 1", (name,))
        if last is None or bool(last["on_"]) != bool(on):
            self.run("INSERT INTO states VALUES(?,?,?)", (int(time.time()), name, 1 if on else 0))

    def seen_device(self, mac, ip, vendor, name, kind, network):
        now = int(time.time())
        row = self.one("SELECT * FROM devices WHERE mac=?", (mac,))
        if row:
            self.run("UPDATE devices SET ip=?, vendor=COALESCE(?,vendor), name=COALESCE(?,name), kind=COALESCE(?,kind), "
                     "last_seen=?, network=? WHERE mac=?", (ip, vendor, name, kind, now, network, mac))
            return False
        self.run("INSERT INTO devices(mac,ip,vendor,name,kind,first_seen,last_seen,network) VALUES(?,?,?,?,?,?,?,?)",
                 (mac, ip, vendor, name, kind, now, now, network))
        return True

    def seen_gateway(self, network, ip, mac):
        """Returns the MACs this network's gateway address had before, when this one is new for it."""
        now = int(time.time())
        before = [r["mac"] for r in self.all("SELECT mac FROM gateways WHERE network=? AND ip=?", (network, ip))]
        self.run("INSERT INTO gateways VALUES(?,?,?,?,?) ON CONFLICT(network,ip,mac) DO UPDATE SET last_seen=excluded.last_seen",
                 (network, ip, mac, now, now))
        return [m for m in before if m != mac] if mac not in before else []

    def prune(self):
        now = int(time.time())
        for table in ("scores", "checks", "events", "states"):
            self.run("DELETE FROM %s WHERE ts<?" % table, (now - KEEP_DAYS * 86400,))
        self.run("DELETE FROM dns WHERE ts<?", (now - DNS_KEEP_DAYS * 86400,))

    def clear_dns(self):
        """Forget every DNS lookup this computer kept. Blocks stay in the signed receipts."""
        n = self.one("SELECT COUNT(*) AS n FROM dns")["n"]
        self.run("DELETE FROM dns")
        return n
