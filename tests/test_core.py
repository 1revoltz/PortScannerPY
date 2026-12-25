import pytest

from scanner.core import scan_ports, scan_ports_async, scan_ports_threaded


@pytest.mark.parametrize("scan", [scan_ports, scan_ports_threaded, scan_ports_async])
def test_engines_find_only_open_ports(scan, serve, closed_port):
    first = serve(lambda connection: None)
    second = serve(lambda connection: None)

    # input order must be kept
    assert scan("127.0.0.1", [second, closed_port, first], 0.5) == [second, first]


@pytest.mark.parametrize("scan", [scan_ports, scan_ports_threaded, scan_ports_async])
def test_engines_accept_empty_list(scan):
    assert scan("127.0.0.1", [], 0.5) == []
