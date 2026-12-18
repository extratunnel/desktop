# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The proof log.

One record per outbound request. A record never holds text: only hashes and
counts. Records are chained (each carries the hash of the one before it and a
counter that only goes up) and signed with the device key, so removing,
reordering or editing a record is detectable by anyone holding the public key.
"""
from __future__ import annotations

import hashlib
import json
import time

from .crypto import new_id, verify_signature

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class ReceiptLog:
    def __init__(self, store, keys):
        self.store, self.keys = store, keys

    def append(self, *, surface, verdict, user_id=None, **fields) -> dict:
        with self.store.transaction() as db:
            last = db.one("SELECT seq, hash FROM receipts ORDER BY seq DESC LIMIT 1")
            body = dict(fields)
            body.update({
                "id": new_id("r_"),
                "n": (last["seq"] if last else 0) + 1,
                "ts": int(time.time()),
                "surface": surface,
                "verdict": verdict,
                "user": user_id,
                "prev": last["hash"] if last else GENESIS,
                "key_id": self.keys.key_id,
            })
            digest = hashlib.sha256(canonical(body)).hexdigest()
            info = {"agent": str(body.get("app") or surface)[:20], "ts": body["ts"], "prev": str(body["prev"])[:16],
                    "sealed": {k: v for k, v in (body.get("sealed") or {}).items()} if isinstance(body.get("sealed"), dict) else {},
                    "bytes": body.get("bytes_out", 0)}
            sig = self.keys.sign(bytes.fromhex(digest), n=body["n"], verdict=verdict, info=info)
            db.run("INSERT INTO receipts(id,ts,user_id,surface,verdict,body,hash,sig) VALUES(?,?,?,?,?,?,?,?)",
                   (body["id"], body["ts"], user_id, surface, verdict, canonical(body).decode(), digest, sig))
        return {"body": body, "hash": digest, "sig": sig}

    @staticmethod
    def _row(row):
        return {"body": json.loads(row["body"]), "hash": row["hash"], "sig": row["sig"]}

    def get(self, receipt_id):
        row = self.store.one("SELECT body,hash,sig FROM receipts WHERE id=?", (receipt_id,))
        return self._row(row) if row else None

    def list(self, user_id=None, limit=100, before=None, verdict=None):
        sql, args = "SELECT seq,body,hash,sig FROM receipts WHERE 1=1", []
        if user_id:
            sql += " AND user_id=?"
            args.append(user_id)
        if verdict:
            sql += " AND verdict=?"
            args.append(verdict)
        if before:
            sql += " AND seq<?"
            args.append(int(before))
        sql += " ORDER BY seq DESC LIMIT ?"
        args.append(int(limit))
        return [self._row(r) for r in self.store.all(sql, args)]

    def export(self, since_seq=0):
        """Every record in order: the whole chain, for an auditor."""
        return [self._row(r) for r in self.store.all(
            "SELECT body,hash,sig FROM receipts WHERE seq>? ORDER BY seq", (since_seq,))]

    def stats(self, user_id=None, days=30):
        since = int(time.time()) - days * 86400
        sql, args = "SELECT ts,verdict,surface,body FROM receipts WHERE ts>=?", [since]
        if user_id:
            sql += " AND user_id=?"
            args.append(user_id)
        out = {"requests": 0, "blocked": 0, "sealed": 0, "bytes_out": 0, "by_type": {}, "by_surface": {}, "by_day": {},
               "by_app": {}, "by_host": {}, "by_hour": {}}
        for row in self.store.all(sql, args):
            body = json.loads(row["body"])
            out["requests"] += 1
            out["blocked"] += row["verdict"] != "pass"
            out["by_surface"][row["surface"]] = out["by_surface"].get(row["surface"], 0) + 1
            out["bytes_out"] += (body.get("bytes_out") or 0) if row["verdict"] == "pass" else 0
            kept = sum((body.get("sealed") or {}).values())
            for group, key in (("by_app", body.get("app") or row["surface"]), ("by_host", body.get("host"))):
                if key:
                    slot = out[group].setdefault(key, {"requests": 0, "sealed": 0, "blocked": 0})
                    slot["requests"] += 1
                    slot["sealed"] += kept
                    slot["blocked"] += row["verdict"] != "pass"
            if row["ts"] >= time.time() - 86400:
                hour = time.strftime("%Y-%m-%dT%H", time.localtime(row["ts"]))
                slot = out["by_hour"].setdefault(hour, {"requests": 0, "sealed": 0, "blocked": 0})
                slot["requests"] += 1
                slot["sealed"] += kept
                slot["blocked"] += row["verdict"] != "pass"
            day = time.strftime("%Y-%m-%d", time.gmtime(row["ts"]))
            entry = out["by_day"].setdefault(day, {"requests": 0, "sealed": 0, "blocked": 0})
            entry["requests"] += 1
            entry["blocked"] += row["verdict"] != "pass"
            for typ, n in (body.get("sealed") or {}).items():
                out["by_type"][typ] = out["by_type"].get(typ, 0) + n
                out["sealed"] += n
                entry["sealed"] += n
        return out


def verify_chain(records, public_key_b64, expect_first_prev=None):
    """Check an exported log. Returns (ok, problems). Needs only the public key."""
    problems, prev, last_n = [], expect_first_prev, None
    for i, rec in enumerate(records):
        body, digest, sig = rec.get("body", {}), rec.get("hash", ""), rec.get("sig", "")
        label = body.get("id", "record %d" % i)
        if hashlib.sha256(canonical(body)).hexdigest() != digest:
            problems.append("%s: contents do not match its hash (edited)" % label)
        elif not verify_signature(public_key_b64, bytes.fromhex(digest), sig):
            problems.append("%s: signature is not valid for this key" % label)
        if prev is not None and body.get("prev") != prev:
            problems.append("%s: does not follow the record before it (missing or reordered)" % label)
        if last_n is not None and body.get("n") != last_n + 1:
            problems.append("%s: counter jumps from %s to %s" % (label, last_n, body.get("n")))
        prev, last_n = digest, body.get("n")
    return not problems, problems
