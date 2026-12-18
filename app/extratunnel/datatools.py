# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Files people attach: tables are analysed blind, documents are sealed.

A table (CSV, Excel sheet, SQLite database) never leaves. The model is shown
the names and types of its columns and writes the analysis as code; the code
runs here on the real rows. A document (text, PDF, Word) is turned into text
and sealed like any other message.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from datetime import date, datetime

from .engine import blindtable
from .engine.certify import violations

MAX_ROWS = 200_000
TABLE_EXT = {".csv", ".tsv", ".xlsx", ".xlsm", ".sqlite", ".sqlite3", ".db"}
DOC_EXT = {".txt", ".md", ".markdown", ".json", ".log", ".xml", ".html", ".htm", ".yaml", ".yml", ".pdf", ".docx",
           ".py", ".js", ".ts", ".sql", ".eml", ".rtf"}

DATA_GUIDE = """DATA
The user has attached data. You are shown only its SHAPE (table names, column names and column types), never a single cell. The real rows exist only on the user's device.

When the question needs the data, reply with exactly one Python code block and nothing else. It runs on the user's device against the real rows, and the user reads what it returns.
- Define exactly one function: def analyze(tables, H), which returns the answer as a plain-text string written for a business reader, with the actual figures in it.
- tables is a dict from table name to a list of row dicts keyed by the column names shown. Values are already typed: whole number is int, decimal number is float, date is datetime.date, text is str. A value is None when the cell is empty.
- H is a dict from handle name to real value: H["NAME_1"] (a str), H["AMT_1"] (a float), H["DATE_1"] (a datetime.date). Use H[...] wherever the question uses a handle. Adjacent NAME handles form one full name: H["NAME_1"] + " " + H["NAME_2"].
- Format money with money(x), a date with day(d) and a month with month(d). These helpers already exist; do not define them.
- Compare text case-insensitively and ignore surrounding spaces.
- You may import only: math, statistics, datetime, collections, itertools. No files, network, input or printing.
When the question does not need the data, answer normally without code."""


def kind_of(name):
    ext = os.path.splitext(name.lower())[1]
    if ext in TABLE_EXT:
        return "table"
    if ext in DOC_EXT:
        return "document"
    return None


def _cell(v):
    if v is None:
        return ""
    if isinstance(v, datetime):
        return v.date().isoformat() if (v.hour, v.minute, v.second) == (0, 0, 0) else v.isoformat(sep=" ")
    if isinstance(v, date):
        return v.isoformat()
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, bytes):
        return ""
    return str(v).strip()


def _safe(name, fallback):
    name = re.sub(r"[^A-Za-z0-9_]+", "_", name.strip()).strip("_").lower()
    return name or fallback


def _rows_from_grid(grid):
    grid = [r for r in grid if any(c != "" for c in r)]
    if not grid:
        return [], []
    header = [h or "column_%d" % (i + 1) for i, h in enumerate(grid[0])]
    seen, columns = {}, []
    for h in header:
        seen[h] = seen.get(h, 0) + 1
        columns.append(h if seen[h] == 1 else "%s_%d" % (h, seen[h]))
    rows = [dict(zip(columns, list(r) + [""] * (len(columns) - len(r)))) for r in grid[1:MAX_ROWS + 1]]
    return rows, columns


def load_tables(name, data: bytes):
    """Return {table name: (rows as dicts of strings, column names)}."""
    stem, ext = os.path.splitext(os.path.basename(name))
    ext = ext.lower()
    if ext in (".csv", ".tsv"):
        text = data.decode("utf-8-sig", errors="replace")
        try:
            dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel_tab if ext == ".tsv" else csv.excel
        grid = [[c.strip() for c in row] for row in csv.reader(io.StringIO(text), dialect)]
        return {_safe(stem, "table"): _rows_from_grid(grid)}
    if ext in (".xlsx", ".xlsm"):
        import openpyxl
        book = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        out = {}
        for i, sheet in enumerate(book.worksheets):
            grid = [[_cell(c) for c in row] for row in sheet.iter_rows(values_only=True)]
            rows, columns = _rows_from_grid(grid)
            if columns:
                out[_safe(sheet.title, "sheet_%d" % (i + 1))] = (rows, columns)
        return out
    if ext in (".sqlite", ".sqlite3", ".db"):
        with tempfile.TemporaryDirectory() as folder:      # a named file that Windows lets SQLite open
            path = os.path.join(folder, "data" + ext)
            with open(path, "wb") as fh:
                fh.write(data)
            db = sqlite3.connect(path)
            try:
                out = {}
                names = [r[0] for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
                for i, table in enumerate(names):
                    cur = db.execute('SELECT * FROM "%s" LIMIT %d' % (table.replace('"', '""'), MAX_ROWS))
                    columns = [d[0] for d in cur.description]
                    rows = [dict(zip(columns, [_cell(v) for v in r])) for r in cur]
                    out[_safe(table, "table_%d" % (i + 1))] = (rows, columns)
            finally:
                db.close()
            return out
    raise ValueError("not a table file: %s" % name)


def describe_tables(tables):
    """Return (shape text that may leave, typed rows that stay, column types)."""
    lines, typed, types = [], {}, {}
    for i, (name, (raw_rows, columns)) in enumerate(tables.items()):
        out_name = name if not violations(name) else "table_%d" % (i + 1)
        shape, rows, col_types, _ = blindtable.describe(raw_rows, columns)
        typed[out_name], types[out_name] = rows, col_types
        lines.append("Table %s:\n%s" % (out_name, shape.split("\n", 1)[1] if "\n" in shape else ""))
    return "\n\n".join(lines), typed, types


def run_analysis(code, typed, types, vault, symbol="$", timeout=60):
    """Run model-written analysis code on the real rows, in a separate process with no network."""
    blindtable.validate(code)
    job = json.dumps({"code": code, "tables": typed, "types": types,
                      "handles": blindtable.handle_values(vault), "symbol": symbol}, default=str)
    cmd = [sys.executable, "-I", "-B", blindtable.RUNNER]
    sandboxed = sys.platform == "darwin" and shutil.which("sandbox-exec") is not None
    if sandboxed:
        cmd = ["sandbox-exec", "-p", blindtable.NO_NETWORK_PROFILE] + cmd
    proc = subprocess.run(cmd, input=job, capture_output=True, text=True, timeout=timeout)
    try:
        result = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise RuntimeError("analysis did not finish: %s" % proc.stderr.strip()[-300:])
    if not result["ok"]:
        raise RuntimeError(result["error"])
    return result["report"], sandboxed


def extract_text(name, data: bytes, limit=400_000):
    ext = os.path.splitext(name.lower())[1]
    if ext == ".pdf":
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(data))
        text = "\n\n".join((page.extract_text() or "") for page in reader.pages)
    elif ext == ".docx":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            xml = z.read("word/document.xml").decode("utf-8", errors="replace")
        xml = re.sub(r"</w:p>", "\n", xml)
        xml = re.sub(r"<w:tab/>", "\t", xml)
        text = re.sub(r"<[^>]+>", "", xml)
        for a, b in (("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'")):
            text = text.replace(a, b)
    else:
        text = data.decode("utf-8-sig", errors="replace")
    return text[:limit].strip()
