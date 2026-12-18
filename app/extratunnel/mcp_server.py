# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""ExtraTunnel as an MCP server: blind data tools for any agent.

    extratunnel mcp --root ~/data                 standalone: results come back sealed
    extratunnel mcp --root ~/data --behind-gateway  when the agent's model calls already go
                                                    through the ExtraTunnel gateway (it seals
                                                    every tool result itself)

The agent can find out what a table looks like and run analysis code on it, but
a tool never hands real rows to the model. There is deliberately no "unseal"
tool: nothing here can turn a handle back into its value for the model.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from . import datatools
from .config import home


def build(roots, behind_gateway=False, scope=None, symbol="$"):
    try:                                    # mcp 2.x
        from mcp.server.mcpserver import MCPServer as FastMCP
    except ImportError:                     # mcp 1.x
        from mcp.server.fastmcp import FastMCP

    from .crypto import Keys
    from .receipts import ReceiptLog
    from .store import Store
    from .tunnel import Blocked, Outbound, TunnelService

    roots = [Path(r).expanduser().resolve() for r in roots]
    store, keys = Store(), Keys()
    svc = TunnelService(store, keys, ReceiptLog(store, keys))
    scope = scope or "mcp:%d" % int(time.time())
    modes = {"user": "strict", "tool": "strict", "assistant": "strict", "system": "strict"}
    server = FastMCP("extratunnel", instructions=(
        "Tools for working with private files without seeing private values. Tables are described by shape only; "
        "analysis code you write runs on the user's machine. Values written like ⟦NAME_1⟧ are sealed "
        "handles: use them exactly as given and never try to decode them."))

    def resolve(path):
        target = Path(path).expanduser()
        if not target.is_absolute():
            target = roots[0] / target
        target = target.resolve()
        if not any(target == r or r in target.parents for r in roots):
            raise ValueError("That path is outside the folders this server was started with.")
        if not target.is_file():
            raise ValueError("No such file.")
        return target

    def out(text, what):
        """What goes back to the model: sealed here, or raw when the gateway seals it downstream."""
        if behind_gateway:
            return text
        ob = Outbound(svc, scope, modes, "mcp", None, tool=what)
        sealed = ob.text(text, "tool")
        try:
            ob.finish(sealed)
        except Blocked as exc:
            return "ExtraTunnel blocked this result: %d item(s) did not pass the outbound check." % exc.count
        return sealed

    def load(path):
        target = resolve(path)
        return datatools.describe_tables(datatools.load_tables(target.name, target.read_bytes()))

    @server.tool()
    def list_files(folder: str = ".") -> str:
        """List the data and document files available in a folder (names only)."""
        base = Path(folder).expanduser()
        base = (roots[0] / base if not base.is_absolute() else base).resolve()
        if not any(base == r or r in base.parents for r in roots):
            raise ValueError("That folder is outside the folders this server was started with.")
        lines = []
        for item in sorted(base.iterdir()):
            kind = datatools.kind_of(item.name) if item.is_file() else ("folder" if item.is_dir() else None)
            if kind:
                lines.append("%s\t%s" % (kind, item.name))
        return out("\n".join(lines) or "No supported files here.", "list_files")

    @server.tool()
    def table_shape(path: str) -> str:
        """Describe a CSV, Excel or SQLite file: table names, column names and column types. Never any cell values."""
        shape, _, _ = load(path)
        ob = Outbound(svc, scope, modes, "mcp", None, tool="table_shape")
        ob.checked(shape)
        ob.finish(shape)
        return shape

    @server.tool()
    def table_analyze(path: str, code: str) -> str:
        """Run analysis code on the real rows of a table file, on the user's machine.

        `code` must define `def analyze(tables, H)` and return a plain-text answer. `tables` maps each table name
        from table_shape to a list of row dicts (typed: int, float, datetime.date, str, or None). `H` maps handle
        names such as "NAME_1" to their real values. Helpers money(x), day(d), month(d) exist. Only math,
        statistics, datetime, collections and itertools may be imported.
        """
        _, typed, types = load(path)
        report, _ = datatools.run_analysis(code, typed, types, svc.vault(scope), symbol)
        if not behind_gateway:
            folder = home() / "reports"
            folder.mkdir(exist_ok=True)
            saved = folder / ("report-%d.txt" % time.time_ns())
            saved.write_text(report, encoding="utf-8")
            os.chmod(saved, 0o600)
            return out(report, "table_analyze") + "\n\n[The full result with real values was saved for the user at %s]" % saved.name
        return report

    @server.tool()
    def read_document(path: str) -> str:
        """Read a text, PDF or Word file. Private details arrive as sealed handles."""
        target = resolve(path)
        if datatools.kind_of(target.name) != "document":
            raise ValueError("Not a document. For tables use table_shape and table_analyze.")
        return out(datatools.extract_text(target.name, target.read_bytes()), "read_document")

    @server.tool()
    def seal_text(text: str) -> str:
        """Replace private details in a piece of text with sealed handles."""
        ob = Outbound(svc, scope, modes, "mcp", None, tool="seal_text")
        sealed = ob.text(text, "tool")
        try:
            ob.finish(sealed)
        except Blocked as exc:
            return "ExtraTunnel blocked this text: %d item(s) did not pass the outbound check." % exc.count
        return sealed

    return server


def _run(args):
    build(args.root or [os.getcwd()], args.behind_gateway, symbol=args.currency).run()


def register(sub):
    m = sub.add_parser("mcp", help="run as an MCP server (blind data tools for agents)")
    m.add_argument("--root", action="append", help="folder the tools may read (repeatable; default: current folder)")
    m.add_argument("--behind-gateway", action="store_true",
                   help="return real results because the gateway seals tool results itself")
    m.add_argument("--currency", default="$")
    m.set_defaults(fn=_run)
