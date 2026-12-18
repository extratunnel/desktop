# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""ExtraTunnel Security: the device and network side of the desktop app.

    checks.py      the catalogue: names, weights, why each matters, how it is fixed, the score
    mac.py, win.py the operating system's own settings, read with stock commands
    net.py         the local network, the router, DNS answers, secure-connection interception
    inventory.py   apps, start-up items, browser extensions, loose secrets
    dnsshield.py   the DNS shield: a filtering resolver on 127.0.0.1 and how the system is pointed at it
    compliance.py  readiness against privacy laws' security expectations (compliance_map.json)
    cloud.py       sign-in and the ExtraTunnel Cloud API (token kept in the system keychain)
    history.py     what is remembered between runs, in security.db
    engine.py      runs it all on a schedule and keeps the latest results
    routes.py      /api/sec/... for the Security screens, and /security/ for the screens themselves
"""
