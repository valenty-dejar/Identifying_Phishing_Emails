import io
import json
import socket
from pathlib import Path
from urllib import error

import pytest

import phishing_checker.reputation as reputation

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class NetworkAccessError(RuntimeError):
    pass


def _blocked(*args, **kwargs):
    raise NetworkAccessError(f"Tests must not use the network (attempted with {args!r})")


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    # Any test that tries to reach the network (TCP, UDP/DNS, name resolution) fails at once.
    for name in ("connect", "connect_ex", "sendto", "sendmsg"):
        monkeypatch.setattr(socket.socket, name, _blocked)
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, _blocked)


@pytest.fixture(autouse=True)
def no_external_api_keys(monkeypatch):
    # Keep tests deterministic even if the developer has API keys exported.
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def fresh_reputation_state():
    reputation.reset_reputation_state()
    yield
    reputation.reset_reputation_state()


# --- Fake HTTP layer for external reputation services ---

PASSING_AUTH = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


class FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Stands in for the real HTTP opener and records every request."""

    def __init__(self, routes=None, default=(200, {"data": {"attributes": {"last_analysis_stats": {}}}})):
        self.routes = routes or {}
        self.default = default
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        code, payload = self.default
        for fragment, response in self.routes.items():
            if fragment in req.full_url:
                code, payload = response
        if code != 200:
            raise error.HTTPError(req.full_url, code, "error", {}, io.BytesIO(b""))
        return FakeResponse(payload)

    @property
    def urls(self):
        return [req.full_url for req in self.requests]


def vt_stats(malicious=0, suspicious=0):
    return (200, {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "suspicious": suspicious}}}})


@pytest.fixture
def opener(monkeypatch):
    fake = FakeOpener()
    monkeypatch.setattr(reputation, "_OPENER", fake)
    monkeypatch.setenv("VT_API_KEY", "test-vt-key")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")
    return fake


def email_with_urls(*urls):
    return {"from": "news@shop.example", **PASSING_AUTH, "urls": list(urls)}


# Every indicator and note line of an analysis result, in severity order.
def all_lines(result):
    return [line for level in ("hard", "medium", "soft", "note") for line in result["signal_summary"].get(level, [])]
