import pytest

from scanner.ports import parse_ports


@pytest.mark.parametrize("spec, expected", [
    ("80", [80]),
    ("443,22,80", [22, 80, 443]),
    ("20-23", [20, 21, 22, 23]),
    ("22,20-23,22", [20, 21, 22, 23]),
    (" 22 , 80 ,", [22, 80]),
    ("1,65535", [1, 65535]),
])
def test_valid_specs(spec, expected):
    assert parse_ports(spec) == expected


@pytest.mark.parametrize("spec", ["", ",", "0", "65536", "http", "80-20", "-5", "1-2-3"])
def test_invalid_specs(spec):
    with pytest.raises(ValueError):
        parse_ports(spec)
