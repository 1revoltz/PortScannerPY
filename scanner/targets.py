"""Turn the target argument into a list of hosts and find which ones are up."""

import errno
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from functools import partial

MAX_HOSTS = 1024

# Ports likely to be either open or actively refused on common systems
DISCOVERY_PORTS = (80, 443, 22, 445)


def is_network(spec):
    """True for CIDR notation such as '192.168.0.0/24'."""
    return "/" in spec


def expand_target(spec):
    """Return the IPv4 addresses for a hostname, an address or a CIDR network.

    Raises ValueError if the target is invalid or cannot be resolved.
    """
    if not is_network(spec):
        try:
            return [socket.gethostbyname(spec)]
        except (OSError, UnicodeError):  # UnicodeError: label empty or too long
            raise ValueError(f"could not resolve host '{spec}'") from None

    try:
        # strict=False accepts a host address: 192.168.0.7/24 means 192.168.0.0/24
        network = ipaddress.IPv4Network(spec, strict=False)
    except ValueError:
        raise ValueError(f"invalid IPv4 network '{spec}'") from None

    # Check the size before building the list: a /8 has 16 million addresses
    if network.num_addresses > MAX_HOSTS:
        raise ValueError(f"network too large: '{spec}' (max {MAX_HOSTS} addresses)")

    return [str(address) for address in network.hosts()]


def is_host_up(host, timeout):
    """Detect a live host without root, using only TCP connections.

    A refused connection also proves the host is up: something sent the RST.
    """
    for port in DISCOVERY_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) in (0, errno.ECONNREFUSED):
                return True
    return False


def discover_hosts(hosts, timeout, workers=100):
    """Return the hosts that answered, in input order."""
    hosts = list(hosts)
    check = partial(is_host_up, timeout=timeout)

    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        up = [host for host, is_up in zip(hosts, executor.map(check, hosts)) if is_up]
    except BaseException:
        # same Ctrl+C handling as scan_ports_threaded
        executor.shutdown(wait=False, cancel_futures=True)
        raise

    executor.shutdown()
    return up
