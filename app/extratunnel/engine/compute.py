# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Compute-at-home: evaluate the model's compute tags on the real values.

The model never sees a value. It writes a small Python expression over handle
names; this module evaluates it locally with a whitelisted AST interpreter.
"""
from __future__ import annotations

import ast
import operator
from datetime import date, timedelta
from decimal import ROUND_HALF_UP, Decimal

_SYMBOL = {"INR": "₹", "USD": "$", "EUR": "€", "GBP": "£", None: ""}


class ComputeError(Exception):
    pass


def _dec(x):
    if isinstance(x, Decimal):
        return x
    if isinstance(x, bool):
        raise ComputeError("boolean used as a number")
    if isinstance(x, (int, float)):
        return Decimal(str(x))
    raise ComputeError("not a number: %r" % (x,))


class Money:
    __slots__ = ("v", "cur")

    def __init__(self, v, cur=None):
        self.v, self.cur = _dec(v), cur

    def _other(self, o):
        if isinstance(o, Money):
            if self.cur and o.cur and self.cur != o.cur:
                raise ComputeError("mixed currencies")
            return o.v, self.cur or o.cur
        return _dec(o), self.cur

    def __add__(self, o):
        v, cur = self._other(o)
        return Money(self.v + v, cur)

    __radd__ = __add__

    def __sub__(self, o):
        v, cur = self._other(o)
        return Money(self.v - v, cur)

    def __rsub__(self, o):
        v, cur = self._other(o)
        return Money(v - self.v, cur)

    def __mul__(self, o):
        if isinstance(o, Money):
            raise ComputeError("money times money")
        return Money(self.v * _dec(o), self.cur)

    __rmul__ = __mul__

    def __truediv__(self, o):
        if isinstance(o, Money):
            return self.v / o.v
        return Money(self.v / _dec(o), self.cur)

    def __neg__(self):
        return Money(-self.v, self.cur)

    def __abs__(self):
        return Money(abs(self.v), self.cur)

    def _cmp(self, o):
        return self._other(o)[0]

    def __lt__(self, o):
        return self.v < self._cmp(o)

    def __le__(self, o):
        return self.v <= self._cmp(o)

    def __gt__(self, o):
        return self.v > self._cmp(o)

    def __ge__(self, o):
        return self.v >= self._cmp(o)

    def __eq__(self, o):
        return isinstance(o, (Money, Decimal, int, float)) and self.v == self._cmp(o)

    def __hash__(self):
        return hash((self.v, self.cur))


def _group(digits, indian):
    if len(digits) <= 3:
        return digits
    if not indian:
        out = ""
        while len(digits) > 3:
            out = "," + digits[-3:] + out
            digits = digits[:-3]
        return digits + out
    head, tail = digits[:-3], digits[-3:]
    parts = []
    while len(head) > 2:
        parts.insert(0, head[-2:])
        head = head[:-2]
    if head:
        parts.insert(0, head)
    return ",".join(parts) + "," + tail


def _fmt_decimal(d, indian=False, group=True):
    q = d.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    sign = "-" if q < 0 else ""
    whole, _, frac = str(abs(q)).partition(".")
    frac = frac.rstrip("0")
    if group:
        whole = _group(whole, indian)
    return sign + whole + ("." + frac.ljust(2, "0") if frac else "")


def display(x):
    """Render a computed value the way it should appear in the final reply."""
    if isinstance(x, Money):
        return _SYMBOL.get(x.cur, "") + _fmt_decimal(x.v, indian=(x.cur == "INR"))
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, Decimal):
        return _fmt_decimal(x)
    if isinstance(x, (int, float)):
        return _fmt_decimal(_dec(x))
    if isinstance(x, date):
        return "%d %s %d" % (x.day, x.strftime("%B"), x.year)
    if isinstance(x, (list, tuple)):
        return ", ".join(display(i) for i in x)
    if x is None:
        return ""
    return str(x)


def _need_date(x):
    if not isinstance(x, date):
        raise ComputeError("not a date with a known value")
    return x


def _flat(args):
    if len(args) == 1 and isinstance(args[0], (list, tuple)):
        return list(args[0])
    return list(args)


def _sum(*args):
    items = _flat(args)
    total = items[0]
    for item in items[1:]:
        total = total + item
    return total


def _avg(*args):
    items = _flat(args)
    return _sum(items) / len(items)


def _round(x, n=0):
    q = Decimal(1).scaleb(-int(n))
    if isinstance(x, Money):
        return Money(x.v.quantize(q, rounding=ROUND_HALF_UP), x.cur)
    return _dec(x).quantize(q, rounding=ROUND_HALF_UP)


def _pick(fn):
    def pick(values, labels):
        values, labels = list(values), list(labels)
        return labels[values.index(fn(values))]
    return pick


FUNCS = {
    "min": lambda *a: min(_flat(a)),
    "max": lambda *a: max(_flat(a)),
    "sum": _sum,
    "avg": _avg,
    "mean": _avg,
    "abs": abs,
    "round": _round,
    "len": len,
    "sorted": lambda x, reverse=False: sorted(x, reverse=bool(reverse)),
    "pct": lambda part, whole: (part / whole) * 100,
    "argmin": _pick(min),
    "argmax": _pick(max),
    "days_between": lambda a, b: Decimal((_need_date(b) - _need_date(a)).days),
    "add_days": lambda d, n: _need_date(d) + timedelta(days=int(_dec(n))),
    "today": date.today,
    "last4": lambda x: display(x).replace(" ", "")[-4:],
    "upper": lambda x: display(x).upper(),
    "lower": lambda x: display(x).lower(),
    "initials": lambda *names: "".join(display(n)[:1].upper() for n in _flat(names)),
    "text": display,
    "str": display,
}

_BIN = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.Div: operator.truediv, ast.Mod: operator.mod}
_CMP = {ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
        ast.Eq: operator.eq, ast.NotEq: operator.ne}


def _add(a, b):
    if isinstance(a, str) or isinstance(b, str):
        return display(a) + display(b)
    return a + b


def evaluate(expr, env):
    """Evaluate one expression. `env` maps handle names to local values."""
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError as exc:
        raise ComputeError("syntax: %s" % exc.msg)

    def ev(node):
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant):
            v = node.value
            if isinstance(v, bool) or v is None or isinstance(v, str):
                return v
            if isinstance(v, (int, float)):
                return Decimal(str(v))
            raise ComputeError("literal not allowed")
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            if node.id in ("True", "False", "None"):
                return {"True": True, "False": False, "None": None}[node.id]
            raise ComputeError("unknown name %s" % node.id)
        if isinstance(node, ast.BinOp):
            left, right = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.Add):
                return _add(left, right)
            if isinstance(node.op, ast.Pow):
                if _dec(right) > 12:
                    raise ComputeError("exponent too large")
                return _dec(left) ** int(_dec(right))
            if type(node.op) in _BIN:
                return _BIN[type(node.op)](left, right)
            raise ComputeError("operator not allowed")
        if isinstance(node, ast.UnaryOp):
            v = ev(node.operand)
            if isinstance(node.op, ast.USub):
                return -v
            if isinstance(node.op, ast.UAdd):
                return v
            if isinstance(node.op, ast.Not):
                return not v
            raise ComputeError("operator not allowed")
        if isinstance(node, ast.BoolOp):
            vals = [ev(v) for v in node.values]
            return all(vals) if isinstance(node.op, ast.And) else any(vals)
        if isinstance(node, ast.Compare):
            left = ev(node.left)
            for op, comp in zip(node.ops, node.comparators):
                right = ev(comp)
                if type(op) not in _CMP or not _CMP[type(op)](left, right):
                    if type(op) not in _CMP:
                        raise ComputeError("comparison not allowed")
                    return False
                left = right
            return True
        if isinstance(node, ast.IfExp):
            return ev(node.body) if ev(node.test) else ev(node.orelse)
        if isinstance(node, (ast.List, ast.Tuple)):
            return [ev(e) for e in node.elts] if isinstance(node, ast.List) else tuple(ev(e) for e in node.elts)
        if isinstance(node, ast.Subscript):
            seq, idx = ev(node.value), node.slice
            if isinstance(idx, ast.Index):   # Python 3.8
                idx = idx.value
            if isinstance(idx, ast.Slice):
                lo = int(ev(idx.lower)) if idx.lower else None
                hi = int(ev(idx.upper)) if idx.upper else None
                return seq[lo:hi]
            return seq[int(ev(idx))]
        if isinstance(node, ast.JoinedStr):
            return "".join(ev(v) for v in node.values)
        if isinstance(node, ast.FormattedValue):
            return display(ev(node.value))
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in FUNCS:
                raise ComputeError("function not allowed")
            args = [ev(a) for a in node.args]
            kwargs = {k.arg: ev(k.value) for k in node.keywords}
            return FUNCS[node.func.id](*args, **kwargs)
        raise ComputeError("%s not allowed" % type(node).__name__)

    try:
        return ev(tree)
    except ComputeError:
        raise
    except Exception as exc:   # arithmetic and type errors from the expression itself
        raise ComputeError("%s: %s" % (type(exc).__name__, exc))
