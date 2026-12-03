import socket
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent

PASSING_AUTH = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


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


def email_with_urls(*urls):
    return {"from": "news@shop.example", **PASSING_AUTH, "urls": list(urls)}


# Every indicator line of an analysis result, in the order found.
def all_lines(result):
    return list(result["signal_summary"])


# Indicator lines that match one ATT&CK technique.
def lines_for(result, technique):
    return [line for line, signal in zip(result["signal_summary"], result["signals"]) if signal["technique"] == technique]
