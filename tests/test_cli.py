import io
import json

import pytest
from rich.console import Console

from scanner.cli import main
from scanner.output import print_results


def run(monkeypatch, *args):
    monkeypatch.setattr("sys.argv", ["scanner", *map(str, args)])
    main()


def test_scan_with_banner_and_json(serve, monkeypatch, capsys, tmp_path):
    port = serve(lambda connection: connection.sendall(b"220 hello\r\n"))
    path = tmp_path / "result.json"
    run(monkeypatch, "127.0.0.1", "-p", port, "-b", "-o", path)

    assert "220 hello" in capsys.readouterr().out
    host = json.loads(path.read_text())["hosts"][0]
    assert host["host"] == "127.0.0.1"
    assert host["open_ports"][0]["port"] == port
    assert host["open_ports"][0]["banner"] == "220 hello"


def test_no_open_ports(closed_port, monkeypatch, capsys):
    run(monkeypatch, "127.0.0.1", "-p", closed_port)
    assert "no open ports found" in capsys.readouterr().out


def test_unwritable_output_still_shows_results(closed_port, monkeypatch, capsys, tmp_path):
    with pytest.raises(SystemExit) as error:
        run(monkeypatch, "127.0.0.1", "-p", closed_port, "-o", tmp_path / "missing" / "x.json")
    assert error.value.code == 1
    assert "no open ports found" in capsys.readouterr().out


@pytest.mark.parametrize("args, code", [
    (["10.0.0.0/8"], 1),
    (["127.0.0.1", "-p", "0"], 2),
    (["127.0.0.1", "-t", "nan"], 2),
    (["127.0.0.1", "-p", "80", "--top-ports", "5"], 2),
])
def test_exit_codes(args, code, monkeypatch):
    with pytest.raises(SystemExit) as error:
        run(monkeypatch, *args)
    assert error.value.code == code


def test_ctrl_c_exits_130(monkeypatch):
    def interrupt(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr("scanner.cli.scan_ports_threaded", interrupt)
    with pytest.raises(SystemExit) as error:
        run(monkeypatch, "127.0.0.1", "-p", "80")
    assert error.value.code == 130


def test_banner_markup_is_shown_literally():
    output = io.StringIO()
    entries = [{"port": 21, "service": "ftp", "banner": "[red]evil[/red]"}]
    print_results(Console(file=output, width=100), {"host": entries}, True)
    assert "[red]evil[/red]" in output.getvalue()
