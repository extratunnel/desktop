# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The proxy auto-config (PAC) file.

Catalogued AI hosts are sent to the Guard proxy. Everything else goes DIRECT and never
touches the proxy. In enforce mode there is no DIRECT fallback for AI hosts, so they fail
if the proxy is down. In monitor mode (which is what the stances Observe and Protect give)
they fall back to DIRECT, so a stopped or crashed ExtraTunnel does not cut anything off.
In off mode, and while ExtraTunnel is disconnected (paused), everything is DIRECT.

The lookup in FindProxyForURL is the same as Catalogue.rule_for, written in plain
ECMAScript 3 so that old PAC engines (Windows, Android) can run it.
"""
from __future__ import annotations

import json
import re

from .catalogue import Catalogue, glob_regex

CONTENT_TYPE = "application/x-ns-proxy-autoconfig"
_ADDR = re.compile(r"^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?):[0-9]{1,5}$")


def render(cat: Catalogue, proxy: str = "127.0.0.1:8788", paused: bool = False) -> str:
    """`paused`: ExtraTunnel is disconnected. Off means off: nothing is sent to the proxy."""
    if not _ADDR.match(proxy):
        raise ValueError("Not a proxy address: %r" % (proxy,))
    if paused:
        return ("// ExtraTunnel is disconnected. Nothing is sent to the proxy.\n"
                "function FindProxyForURL(url, host) {\n  return \"DIRECT\";\n}\n")
    if cat.mode == "off":
        return ("// ExtraTunnel Guard is off. Nothing is sent to the proxy.\n"
                "function FindProxyForURL(url, host) {\n  return \"DIRECT\";\n}\n")
    via = "PROXY %s" % proxy if cat.mode == "enforce" else "PROXY %s; DIRECT" % proxy
    exact = {p: 1 if r.klass else 0 for p, r in sorted(cat.exact.items())}
    suffix = [[s, 1 if r.klass else 0] for s, r in sorted(cat.suffix.items(), key=lambda kv: (-len(kv[0]), kv[0]))]
    globs = ",\n  ".join("[/%s/, %d, %d]" % (glob_regex(r.pattern), r.literal, 1 if r.klass else 0) for _, r in cat.globs)
    return """// ExtraTunnel Guard, %(mode)s mode. Generated from the host catalogue; do not edit by hand.
// AI hosts go to the Guard proxy. Everything else connects directly.
var P = %(via)s;
var D = "DIRECT";
var E = %(exact)s;
var S = %(suffix)s;
var G = [
  %(globs)s
];
function FindProxyForURL(url, host) {
  var i, s, hit = -1, lit = -1;
  host = String(host).toLowerCase();
  if (host.charAt(host.length - 1) === ".") host = host.substring(0, host.length - 1);
  if (Object.prototype.hasOwnProperty.call(E, host)) return E[host] ? P : D;
  for (i = 0; i < S.length; i++) {
    s = S[i][0];
    if (host.length > s.length && host.substring(host.length - s.length) === s) {
      hit = S[i][1];
      lit = s.length;
      break;
    }
  }
  for (i = 0; i < G.length; i++) {
    if (G[i][1] > lit && G[i][0].test(host)) {
      hit = G[i][2];
      break;
    }
  }
  return hit === 1 ? P : D;
}
""" % {"mode": cat.mode, "via": json.dumps(via), "exact": json.dumps(exact, separators=(",", ":")),
       "suffix": json.dumps(suffix, separators=(",", ":")), "globs": globs}
