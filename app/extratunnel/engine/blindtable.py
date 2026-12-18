# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Shape-only analysis of tables.

The cloud model is shown the column names and types of a table, never a single
cell. It writes the analysis as code; the code runs here, on the real rows.
"""
from __future__ import annotations

import ast
import csv
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import date
from decimal import Decimal

from .certify import violations
from .lexicon import get_lexicon

RUNNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_runner.py")
ALLOWED_MODULES = {"math", "statistics", "datetime", "collections", "itertools"}
BANNED_NAMES = {"eval", "exec", "compile", "open", "__import__", "input", "globals", "locals", "vars",
                "getattr", "setattr", "delattr", "breakpoint", "exit", "quit", "help", "memoryview"}
NO_NETWORK_PROFILE = "(version 1)(allow default)(deny network*)(deny file-write*)"

TABLE_GUIDE = """You are a data analyst working behind a privacy tunnel. You are shown only the SHAPE of a table (its column names and types), never its contents, together with a question. Private particulars in the question are replaced by sealed handles such as ⟦NAME_1⟧ or ⟦AMT_2⟧; their real values exist only on the user's device.

Write Python that answers the question. It will run on the user's device against the real table.

Contract:
- Define exactly one function: def analyze(rows, H), which returns the report.
- rows is a list of dicts keyed by the column names shown. Values are already typed. Types are given in plain words: whole number means int, decimal number means float, date means datetime.date, text means str. A value can be None when the cell is empty.
- H is a dict from handle name to real value, for example H["NAME_1"] (text, a str), H["AMT_1"] (number, a float), H["DATE_1"] (date, a datetime.date). The type of each handle is listed after the question. Use H[...] wherever the question uses a handle. Adjacent NAME handles form one full name: H["NAME_1"] + " " + H["NAME_2"].
- Return the final answer as a plain-text string written for a business reader, with the actual figures in it. Format money with money(x), a date with day(d) and a month with month(d); these helpers are already defined, so do not define them.
- Compare hidden text values case-insensitively and ignore surrounding spaces.
- You may import only: math, statistics, datetime, collections, itertools. No files, network, input or printing.
- Reply with one Python code block and nothing else."""

_ISO = re.compile(r"\d{4}-\d{2}-\d{2}")
_INT = re.compile(r"-?\d+")
_FLOAT = re.compile(r"-?\d+\.\d+")


def load_csv(path):
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        return list(reader), list(reader.fieldnames)


def _kind(values):
    values = [v for v in values if v != ""]
    if values and all(_ISO.fullmatch(v) for v in values):
        return "date"
    if values and all(_INT.fullmatch(v) for v in values):
        return "int"
    if values and all(_INT.fullmatch(v) or _FLOAT.fullmatch(v) for v in values):
        return "float"
    return "str"


def describe(raw_rows, columns):
    """Return (shape text that may leave, typed rows that stay, column types, name map)."""
    lex = get_lexicon()
    types, lines, rename = {}, [], {}
    for idx, col in enumerate(columns):
        values = [r[col].strip() for r in raw_rows]
        kind = _kind(values)
        out_name = col if not violations(col) else "column_%d" % (idx + 1)
        rename[col] = out_name
        types[out_name] = kind
        note = {"date": "date", "int": "whole number", "float": "decimal number", "str": "text"}[kind]
        if kind == "str":
            distinct = sorted(set(values))
            words_ok = all(lex.is_clear(w) for v in distinct for w in re.findall(r"[^\W\d_]+", v))
            if not distinct:
                note += ", empty"
            elif len(distinct) <= 12 and words_ok and not any(c.isdigit() for v in distinct for c in v):
                note += ", one of: " + ", ".join(distinct)
            else:
                note += ", values hidden"
        lines.append("- %s (%s)" % (out_name, note))

    rows = []
    for r in raw_rows:
        row = {}
        for col in columns:
            v, kind = r[col].strip(), types[rename[col]]
            if v == "":
                row[rename[col]] = None
            elif kind == "int":
                row[rename[col]] = int(v)
            elif kind == "float":
                row[rename[col]] = float(v)
            else:
                row[rename[col]] = v
        rows.append(row)
    return "Table columns:\n" + "\n".join(lines), rows, types, rename


def extract_code(reply):
    m = re.search(r"```(?:python)?\s*\n(.*?)```", reply, re.S)
    return (m.group(1) if m else reply).strip()


def validate(code):
    """Static check of model-written code before it is allowed to run."""
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in ALLOWED_MODULES:
                    raise ValueError("import not allowed: %s" % alias.name)
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] not in ALLOWED_MODULES:
                raise ValueError("import not allowed: %s" % node.module)
        elif isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            raise ValueError("private attribute not allowed: %s" % node.attr)
        elif isinstance(node, ast.Name) and (node.id in BANNED_NAMES or node.id.startswith("__")):
            raise ValueError("name not allowed: %s" % node.id)
    if not any(isinstance(n, ast.FunctionDef) and n.name == "analyze" for n in tree.body):
        raise ValueError("no analyze() function")


def handle_values(vault):
    out = {}
    for handle, e in vault.entries.items():
        if isinstance(e.value, Decimal):
            out[handle] = {"kind": "float", "value": float(e.value)}
        elif isinstance(e.value, date):
            out[handle] = {"kind": "date", "value": e.value.isoformat()}
        else:
            out[handle] = {"kind": "str", "value": e.text}
    return out


def run(code, rows, types, vault, symbol="", timeout=30):
    validate(code)
    job = json.dumps({"code": code, "rows": rows, "types": types,
                      "handles": handle_values(vault), "symbol": symbol})
    cmd = [sys.executable, "-I", "-B", RUNNER]
    sandboxed = shutil.which("sandbox-exec") is not None
    if sandboxed:
        cmd = ["sandbox-exec", "-p", NO_NETWORK_PROFILE] + cmd
    proc = subprocess.run(cmd, input=job, capture_output=True, text=True, timeout=timeout)
    try:
        result = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise RuntimeError("analysis did not finish: %s" % proc.stderr.strip()[-300:])
    if not result["ok"]:
        raise RuntimeError("analysis failed: %s" % result["error"])
    return result["report"], sandboxed
