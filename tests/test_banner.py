import time

import pytest

from scanner import banner
from scanner.banner import _clean, grab_banner, grab_banners, service_name


@pytest.mark.parametrize("data, expected", [
    (b"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"),
    (b"\r\n\r\n220 ready\r\n", "220 ready"),
    (b"HTTP/1.1 200 OK\r\nDate: x\r\nserver: nginx\r\n\r\n", "nginx"),
    (b"HTTP/1.1 200 OK\r\nDate: x\r\n\r\n", "HTTP/1.1 200 OK"),
    (b"J\x00\x00\x00\n5.0.51a-3ubuntu5\x00\x08\x00\x00\x00salt", "5.0.51a-3ubuntu5"),
    (b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfb\x27", None),
    (b"\xff\xfe\x00\x01", None),
    (b"", None),
])
def test_clean(data, expected):
    assert _clean(data) == expected


def test_clean_removes_terminal_escape_codes():
    assert "\x1b" not in _clean(b"\x1b[2J\x1b]0;owned\x07 hello")


def test_clean_limits_length():
    assert len(_clean(b"A" * 1000)) == banner.MAX_BANNER_LENGTH


def test_service_name():
    assert service_name(22) == "ssh"
    assert service_name(65000) == "unknown"


def test_server_that_speaks_first(serve):
    port = serve(lambda connection: connection.sendall(b"220 hello\r\n"))
    assert grab_banner("127.0.0.1", port, 1) == "220 hello"


def test_server_that_closes_without_speaking(serve):
    port = serve(lambda connection: None)
    assert grab_banner("127.0.0.1", port, 1) is None


def test_silent_server_times_out(serve):
    port = serve(lambda connection: connection.recv(1))  # blocks until we hang up
    start = time.perf_counter()
    assert grab_banner("127.0.0.1", port, 0.2) is None
    assert time.perf_counter() - start < 1


def test_http_port_receives_a_probe(serve, monkeypatch):
    def handler(connection):
        if connection.recv(1024).startswith(b"HEAD / "):
            connection.sendall(b"HTTP/1.0 200 OK\r\nServer: test/1.0\r\n\r\n")

    port = serve(handler)
    monkeypatch.setitem(banner.PROBES, port, banner.HTTP_PROBE)
    assert grab_banner("127.0.0.1", port, 1) == "test/1.0"


def test_grab_banners_maps_each_port(serve, closed_port):
    port = serve(lambda connection: connection.sendall(b"220 hello\r\n"))
    assert grab_banners("127.0.0.1", [port, closed_port], 1) == {
        port: "220 hello",
        closed_port: None,
    }
