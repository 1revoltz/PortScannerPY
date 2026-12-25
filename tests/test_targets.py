import errno
import socket

import pytest

from scanner import targets
from scanner.targets import discover_hosts, expand_target


@pytest.mark.parametrize("spec, expected", [
    ("127.0.0.1", ["127.0.0.1"]),
    ("192.0.2.0/30", ["192.0.2.1", "192.0.2.2"]),
    ("192.0.2.2/30", ["192.0.2.1", "192.0.2.2"]),
    ("192.0.2.7/32", ["192.0.2.7"]),
])
def test_expand_target(spec, expected):
    assert expand_target(spec) == expected


@pytest.mark.parametrize("spec", [
    "192.0.2.0/33", "192.0.2.0/", "host/24", "10.0.0.0/8", "::1/128", "a..b",
])
def test_invalid_targets(spec):
    with pytest.raises(ValueError):
        expand_target(spec)


def test_unresolvable_host(monkeypatch):
    def fail(host):
        raise socket.gaierror

    monkeypatch.setattr(socket, "gethostbyname", fail)
    with pytest.raises(ValueError, match="could not resolve"):
        expand_target("missing.invalid")


@pytest.mark.parametrize("code, expected", [
    (0, ["192.0.2.1"]),
    (errno.ECONNREFUSED, ["192.0.2.1"]),
    (errno.EAGAIN, []),  # what connect_ex returns on timeout
    (errno.EHOSTUNREACH, []),
])
def test_discovery(monkeypatch, code, expected):
    monkeypatch.setattr(targets.socket.socket, "connect_ex", lambda self, address: code)
    assert discover_hosts(["192.0.2.1"], 0.1) == expected
