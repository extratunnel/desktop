# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Runs model-written analysis code against the real table, locally.

Started as a separate process with no network and no file writes. Reads one
JSON job on stdin and prints one JSON result on stdout.
"""
import json
import sys
from datetime import date

ALLOWED_MODULES = ("math", "statistics", "datetime", "collections", "itertools")
# Loaded behind the scenes by date formatting and parsing; never importable by name
# from the analysis code, which is checked before it runs.
INTERNAL_MODULES = ("time", "_strptime")


def _import(name, globals=None, locals=None, fromlist=(), level=0):
    if level or name.split(".")[0] not in ALLOWED_MODULES + INTERNAL_MODULES:
        raise ImportError("module not allowed: %s" % name)
    return __import__(name, globals, locals, fromlist, level)


def _group(digits, indian):
    if len(digits) <= 3:
        return digits
    if not indian:
        return "{:,}".format(int(digits))
    head, tail, parts = digits[:-3], digits[-3:], []
    while len(head) > 2:
        parts.insert(0, head[-2:])
        head = head[:-2]
    if head:
        parts.insert(0, head)
    return ",".join(parts) + "," + tail


def main():
    job = json.load(sys.stdin)
    symbol = job.get("symbol", "")

    def money(x):
        x = round(float(x), 2)
        whole, frac = ("%.2f" % abs(x)).split(".")
        body = _group(whole, symbol == "₹") + ("" if frac == "00" else "." + frac)
        return ("-" if x < 0 else "") + symbol + body

    def day(d):
        return "%d %s %d" % (d.day, d.strftime("%B"), d.year)

    def month(d):
        return "%s %d" % (d.strftime("%B"), d.year)

    def typed(value, kind):
        if value is None:
            return None
        if kind == "date":
            return date.fromisoformat(value)
        return value

    handles = {k: typed(v["value"], v["kind"]) for k, v in job["handles"].items()}
    if "tables" in job:      # several tables: analyze(tables, H)
        rows = {name: [{c: typed(v, job["types"][name][c]) for c, v in row.items()} for row in table]
                for name, table in job["tables"].items()}
    else:                    # one table: analyze(rows, H)
        rows = [{c: typed(v, job["types"][c]) for c, v in row.items()} for row in job["rows"]]

    safe = {n: getattr(__builtins__, n) if not isinstance(__builtins__, dict) else __builtins__[n] for n in (
        "abs", "all", "any", "bool", "dict", "enumerate", "filter", "float", "format", "frozenset",
        "int", "isinstance", "len", "list", "map", "max", "min", "range", "repr", "reversed", "round",
        "set", "sorted", "str", "sum", "tuple", "zip", "next", "iter", "divmod", "pow", "ord", "chr", "slice",
        "StopIteration", "AttributeError", "ArithmeticError", "Exception", "ValueError", "KeyError",
        "TypeError", "ZeroDivisionError", "IndexError", "True", "False", "None")
        if n not in ("True", "False", "None")}
    safe["__import__"] = _import
    safe["print"] = lambda *a, **k: None
    scope = {"__builtins__": safe, "money": money, "day": day, "month": month}
    try:
        exec(compile(job["code"], "<analysis>", "exec"), scope)
        report = scope["analyze"](rows, handles)
        print(json.dumps({"ok": True, "report": str(report)}))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}))


if __name__ == "__main__":
    main()
