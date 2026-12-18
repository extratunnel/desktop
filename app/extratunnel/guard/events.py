# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Guard's record of decisions, rate-limited.

The first hit on a host is written at once. Further hits on the same host with the same
outcome inside the window are only counted, and written as one event with the count when
the window closes. Only the host name, its class and the outcome are kept. Paths, queries
and bodies are never seen by Guard, so they cannot be recorded.
"""
from __future__ import annotations

import json
import logging
import time

log = logging.getLogger("extratunnel.guard")
KIND = "guard"
WINDOW = 60
MAX_OPEN = 2000


class EventLog:
    def __init__(self, store, window=WINDOW, clock=time.time):
        self.store, self.window, self.clock = store, window, clock
        self._open = {}  # (host, klass, action) -> [window start, hits not yet written]

    def record(self, host, klass, action):
        now, key = self.clock(), (host, klass, action)
        slot = self._open.get(key)
        if slot and now - slot[0] < self.window:
            slot[1] += 1
            return
        if slot and slot[1]:
            self._write(key, slot[1])
        self._open[key] = [now, 0]
        self._write(key, 1)
        if len(self._open) > MAX_OPEN:
            self.flush()
            if len(self._open) > MAX_OPEN:
                self.flush(everything=True)

    def flush(self, everything=False):
        """Write the counts of windows that have closed (or of all windows, on shutdown)."""
        now = self.clock()
        for key, slot in list(self._open.items()):
            if everything or now - slot[0] >= self.window:
                if slot[1]:
                    self._write(key, slot[1])
                del self._open[key]

    def pending(self):
        return {key: slot[1] for key, slot in self._open.items() if slot[1]}

    def _write(self, key, count):
        try:
            self.store.event(KIND, user_id=None, host=key[0], klass=key[1], action=key[2], count=count)
        except Exception:  # the proxy must keep working if the log cannot be written
            log.exception("Guard could not record an event")


def recent(store, hours=24, actions=("block",), limit=20, extra=None):
    """Hits per host over the last hours, most hits first. ``extra`` adds counts not yet written."""
    rows = store.all("SELECT ts, detail FROM events WHERE kind=? AND ts>=? ORDER BY id", (KIND, int(time.time() - hours * 3600)))
    by_host = {}
    for row in rows:
        d = json.loads(row["detail"] or "{}")
        if d.get("action") in actions:
            item = by_host.setdefault(d.get("host"), {"host": d.get("host"), "klass": d.get("klass"), "count": 0, "last": 0})
            item["count"] += int(d.get("count") or 1)
            item["last"] = max(item["last"], row["ts"])
    for (host, klass, action), count in (extra or {}).items():
        if action in actions:
            item = by_host.setdefault(host, {"host": host, "klass": klass, "count": 0, "last": int(time.time())})
            item["count"] += count
    return sorted(by_host.values(), key=lambda i: (-i["count"], i["host"] or ""))[:limit]


def last(store, actions=("block", "monitor"), limit=10):
    """The most recent recorded events, newest first."""
    rows = store.all("SELECT ts, detail FROM events WHERE kind=? ORDER BY id DESC LIMIT 400", (KIND,))
    out = []
    for row in rows:
        d = json.loads(row["detail"] or "{}")
        if d.get("action") in actions:
            out.append({"ts": row["ts"], "host": d.get("host"), "klass": d.get("klass"), "action": d.get("action"),
                        "count": int(d.get("count") or 1)})
            if len(out) >= limit:
                break
    return out
