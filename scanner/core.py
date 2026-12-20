import asyncio
import socket
from concurrent.futures import ThreadPoolExecutor
from functools import partial


def scan_port(host, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        if s.connect_ex((host, port)) != 0:
            return False
        # On loopback the kernel may pick the target port as our own source port and
        # connect the socket to itself ("self-connect"): that is not an open port
        return s.getsockname() != s.getpeername()


async def scan_port_async(host, port, timeout):
    """Check one port without blocking the event loop."""
    try:
        # open_connection creates its own socket; wait_for cancels it after timeout
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, TimeoutError):
        # OSError covers refused/unreachable; TimeoutError means no answer (filtered)
        return False

    # same self-connect check as scan_port
    is_open = writer.get_extra_info("sockname") != writer.get_extra_info("peername")
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass  # peer already reset the connection; the result stays the same
    return is_open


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


async def _worker(host, port_iter, timeout, results):
    # All workers share one iterator, so each port is taken by exactly one worker.
    # No lock needed: there is a single thread and next() never pauses at an await.
    for port in port_iter:
        results[port] = await scan_port_async(host, port, timeout)


async def _scan_ports_async(host, ports, timeout, concurrency):
    # A fixed pool of workers instead of one task per port behind a Semaphore:
    # cancelling ~65k tasks queued on a Semaphore is quadratic in CPython and made
    # Ctrl+C hang for minutes; with N workers only N tasks ever exist
    results = {}
    port_iter = iter(ports)
    workers = [_worker(host, port_iter, timeout, results) for _ in range(concurrency)]
    await asyncio.gather(*workers)
    return [port for port in ports if results[port]]


def scan_ports_async(host, ports, timeout, concurrency=500):
    """Scan ports concurrently with asyncio (single thread); returns open ports in input order."""
    ports = list(ports)
    # asyncio.run starts the event loop; on Ctrl+C it cancels every task by itself
    return asyncio.run(_scan_ports_async(host, ports, timeout, concurrency))
