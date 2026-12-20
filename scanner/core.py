import socket
from concurrent.futures import ThreadPoolExecutor
from functools import partial


def scan_port(host, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def scan_ports(host, ports, timeout):
    open_ports = []

    for port in ports:
        if scan_port(host, port, timeout):
            open_ports.append(port)

    return open_ports


def scan_ports_threaded(host, ports, timeout, workers=100):
    """Scan ports concurrently with a thread pool; returns open ports in input order."""
    ports = list(ports)  # we iterate twice (map + zip), so a one-shot iterator won't do

    # partial fixes host and timeout, leaving a function that takes only the port
    check = partial(scan_port, host, timeout=timeout)

    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        # map runs check(port) on the pool's threads and yields results in input order
        results = executor.map(check, ports)
        open_ports = [port for port, is_open in zip(ports, results) if is_open]
    except BaseException:
        # Ctrl+C (KeyboardInterrupt) or any error: drop queued ports instead of
        # waiting for all of them; only the connections already running finish
        executor.shutdown(wait=False, cancel_futures=True)
        raise

    executor.shutdown()
    return open_ports
