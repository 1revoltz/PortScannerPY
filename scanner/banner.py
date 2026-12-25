"""Banner grabbing: ask an open port what is running behind it."""

import re
import socket
from concurrent.futures import ThreadPoolExecutor
from functools import partial

MAX_BANNER_LENGTH = 80

SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios",
    143: "imap",
    443: "https",
    445: "smb",
    993: "imaps",
    995: "pop3s",
    1099: "java-rmi",
    1723: "pptp",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5900: "vnc",
    6000: "x11",
    6667: "irc",
    8000: "http",
    8009: "ajp",
    8080: "http",
    8180: "http",
}

# HTTP servers stay silent until the client speaks; other protocols greet us first
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
PROBES = {port: HTTP_PROBE for port, name in SERVICES.items() if name == "http"}

# Telnet opens with 3-byte option negotiation (IAC, command, option), not text
TELNET_NEGOTIATION = re.compile(rb"\xff[\xfb-\xfe].", re.DOTALL)


def service_name(port):
    """Usual service for a port. A guess based on the number, not a detection."""
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")  # reads /etc/services on Linux
    except OSError:
        return "unknown"


def _clean(data):
    """Turn raw bytes from the network into one short printable line, or None."""
    text = TELNET_NEGOTIATION.sub(b"", data).decode("utf-8", errors="ignore")

    if text.startswith("HTTP/"):
        match = re.search(r"^server:(.*)$", text, re.IGNORECASE | re.MULTILINE)
        if match:
            text = match.group(1)

    # NUL also separates fields: MySQL sends its version inside a binary packet
    for piece in re.split(r"[\r\n\0]+", text):
        # A hostile server could send escape codes to manipulate our terminal,
        # so only printable characters are allowed through
        piece = "".join(char for char in piece if char.isprintable()).strip()
        if len(piece) >= 3:  # shorter pieces are usually leftovers of binary data
            return piece[:MAX_BANNER_LENGTH]

    return None


def grab_banner(host, port, timeout):
    """Return the banner of an open port, or None if it says nothing useful."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            if port in PROBES:
                s.sendall(PROBES[port])
            return _clean(s.recv(1024))
    except OSError:  # includes TimeoutError and connection resets
        return None


def grab_banners(host, ports, timeout, workers=100):
    """Grab banners concurrently; returns a dict of port -> banner (or None)."""
    ports = list(ports)
    grab = partial(grab_banner, host, timeout=timeout)

    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        banners = dict(zip(ports, executor.map(grab, ports)))
    except BaseException:
        # same Ctrl+C handling as scan_ports_threaded
        executor.shutdown(wait=False, cancel_futures=True)
        raise

    executor.shutdown()
    return banners
