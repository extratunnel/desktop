# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture(autouse=True)
def every_kind_protected(monkeypatch):
    """The product's default swaps only the harmful kinds (protection.py). These tests were written for the
    strictest level, where every kind is swapped; tests of the other levels set the level themselves."""
    monkeypatch.setenv("EXTRATUNNEL_PROTECTION", "everything")


@pytest.fixture()
def enforce(monkeypatch):
    """The stance Enforce for a whole test: refuse what Guard's rules refuse, stop a request that fails a check.
    The product's default is Protect, where nothing is refused (stance.py); tests of the strict behaviour ask for
    this fixture, and tests/test_stance.py covers the default and Observe."""
    monkeypatch.setenv("EXTRATUNNEL_STANCE", "enforce")


@pytest.fixture()
def intercept_way(monkeypatch):
    """Coding tools connected the intercept way (proxy and certificate variables). The product's default is the
    gateway way, by address; an admin opts in to this one, here for a whole installation."""
    monkeypatch.setenv("EXTRATUNNEL_WAY", "intercept")


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("EXTRATUNNEL_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


@pytest.fixture()
def app(home):
    from extratunnel.server import create_app
    return create_app()


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient
    with TestClient(app) as c:
        c.headers.update({"X-ET": "1"})
        r = c.post("/api/auth/signup", json={"email": "owner@example.com", "name": "Owner", "password": "correct horse battery"})
        assert r.status_code == 200, r.text
        yield c


@pytest.fixture()
def token(client):
    def make(profile="chat"):
        return client.post("/api/tokens", json={"name": "t", "profile": profile}).json()["token"]
    return make
