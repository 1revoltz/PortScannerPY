# PortScannerPY

A TCP connect port scanner written in Python to learn how sockets, concurrency
and service identification work. It uses only the standard library, plus
[rich](https://github.com/Textualize/rich) for the output tables.

![Scan of a Metasploitable 2 VM](docs/demo.svg)

*Real results from a Metasploitable 2 VM in an isolated network, with the address
replaced by a name.*

## Legal and ethical notice

Only scan machines you own or have explicit permission to test. Unauthorized
scanning may be illegal and usually violates the terms of your network provider.
To practice, use `127.0.0.1`, a vulnerable VM in an isolated network, or
`scanme.nmap.org`, which the Nmap project provides for light testing.

## Features

- Two concurrency engines: thread pool and asyncio
- Port lists and ranges, or the most common ports
- Banner grabbing, with an HTTP probe on common web ports
- CIDR networks, with host discovery that does not need root
- Terminal tables and JSON output

## Installation

Requires Python 3.11 or newer.

```sh
git clone https://github.com/1revoltz/PortScannerPY.git
cd PortScannerPY
python -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

```sh
.venv/bin/python -m scanner 127.0.0.1                        # ports 1-1024
.venv/bin/python -m scanner 127.0.0.1 -p 22,80,8000-9000     # chosen ports
.venv/bin/python -m scanner 127.0.0.1 --top-ports 20 -b      # common ports + banners
.venv/bin/python -m scanner 192.0.2.0/24 -p 22 -o hosts.json # a network, saved as JSON
```

| Option | Meaning | Default |
| --- | --- | --- |
| `-p`, `--ports` | Ports to scan, e.g. `22,80,1000-2000` | `1-1024` |
| `--top-ports N` | Scan the N most common ports (max 20) | |
| `-t`, `--timeout` | Connection timeout in seconds | `0.5` |
| `-w`, `--workers` | Concurrent connections (1-500) | `100` |
| `-m`, `--mode` | `threads` or `async` | `threads` |
| `-b`, `--banners` | Show what open ports answer | off |
| `--banner-timeout` | Seconds to wait for each banner | `3.0` |
| `--no-discovery` | Scan every address of a network | off |
| `-o`, `--output` | Also save the results as JSON | |

Exit codes: `0` success, `1` runtime error, `2` invalid arguments, `130` interrupted.

## How it works

The scanner completes a normal TCP handshake with each port (`connect`), so it
needs no special privileges:

- **Handshake completes:** the port is open.
- **Connection refused:** the port is closed, but the host is up.
- **No answer before the timeout:** a firewall is probably dropping packets.

Closed and filtered ports are not reported separately.

For networks, a host counts as up if it accepts *or refuses* a connection on port
80, 443, 22 or 445. Hosts are scanned one at a time, with the ports of each host
scanned concurrently.

Banners are untrusted data. Control characters are removed so a hostile server
cannot send escape codes to the terminal.

## Performance

Measured on a Ryzen 7 5700X with a 0.5 s timeout.

| Scenario | Workers | Threads | asyncio |
| --- | --- | --- | --- |
| 100 ports, no answer | 1 | 50.2 s | - |
| 1,024 ports, no answer | 500 | 1.5 s | 1.5 s |
| 65,535 ports, local VM | 500 | 2.8 s | 4.5 s |
| 65,535 ports, loopback | 500 | 2.7 s | 5.2 s |

When ports do not answer, almost all the time is spent waiting, so both engines
tie. When answers are immediate, CPU overhead dominates and threads were faster.

## Validation

All 65,535 ports of a Metasploitable 2 VM were scanned with this tool and with
`nmap -sT`. Both found the same 30 open ports.

## Limitations

- TCP over IPv4 only: no UDP, IPv6 or SYN scan.
- Connect scans are easy to detect and are logged by many services.
- On slow networks, a short timeout can miss open ports. Increase `-t`.
- Service names are guesses based on the port number.
- There is no TLS support, so HTTPS ports usually show no banner.
- Services that do a slow reverse DNS lookup may need a longer `--banner-timeout`.
- Discovery misses hosts that silently drop all four probes. Use `--no-discovery`.

## Tests

```sh
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

The tests use temporary servers on loopback and need no external network.

## License

[MIT](LICENSE)
