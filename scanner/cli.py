import argparse
import socket
import sys
import time

from .core import scan_ports_async, scan_ports_threaded
from .ports import parse_ports, TOP_PORTS


def port_spec(text):
    """argparse type: parse a port spec like '22,80,1-1024' into a list of ports."""
    try:
        return parse_ports(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def top_ports_count(text):
    """argparse type: number of top ports, between 1 and len(TOP_PORTS)."""
    try:
        n = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: '{text}'") from None

    if not 1 <= n <= len(TOP_PORTS):
        raise argparse.ArgumentTypeError(f"must be between 1 and {len(TOP_PORTS)}")

    return n


def positive_float(text):
    """argparse type: a float greater than zero (used for the timeout)."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: '{text}'") from None

    # 'not value > 0' also rejects NaN, since every comparison with NaN is False
    if not value > 0 or value == float("inf"):
        raise argparse.ArgumentTypeError("must be a positive number")

    return value


MAX_WORKERS = 500


def workers_count(text):
    """argparse type: number of worker threads, between 1 and MAX_WORKERS."""
    try:
        n = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: '{text}'") from None

    # each thread holds an open socket; too many hit the open-files limit (ulimit -n)
    if not 1 <= n <= MAX_WORKERS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_WORKERS}")

    return n


def build_parser():
    parser = argparse.ArgumentParser(
        prog="scanner",
        description="Simple TCP connect port scanner.",
    )
    parser.add_argument("target", help="hostname or IP address to scan")

    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "-p", "--ports",
        type=port_spec,
        default="1-1024",
        help="ports to scan, e.g. 22,80,1000-2000 (default: 1-1024)",
    )
    group.add_argument(
        "--top-ports",
        type=top_ports_count,
        metavar="N",
        help=f"scan the N most common ports (max {len(TOP_PORTS)})",
    )

    parser.add_argument(
        "-t", "--timeout",
        type=positive_float,
        default=0.5,
        help="connection timeout in seconds (default: 0.5)",
    )
    parser.add_argument(
        "-w", "--workers",
        type=workers_count,
        default=100,
        help=f"number of concurrent connections, 1 = sequential (default: 100, max {MAX_WORKERS})",
    )
    parser.add_argument(
        "-m", "--mode",
        choices=["threads", "async"],
        default="threads",
        help="concurrency engine: thread pool or asyncio (default: threads)",
    )
    return parser


def main():
    args = build_parser().parse_args()

    # --top-ports wins when given; otherwise args.ports holds -p or its default
    ports = TOP_PORTS[:args.top_ports] if args.top_ports else args.ports

    # Invalid host / DNS failure -> socket.gaierror
    try:
        target = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"Error: could not resolve host '{args.target}'", file=sys.stderr)
        sys.exit(1)

    print(f"Scanning {target} ({len(ports)} ports, {args.mode}, {args.workers} workers)...")
    start = time.perf_counter()

    # Ctrl+C -> KeyboardInterrupt; 130 is the standard "interrupted" exit code
    try:
        if args.mode == "async":
            open_ports = scan_ports_async(target, ports, args.timeout, args.workers)
        else:
            open_ports = scan_ports_threaded(target, ports, args.timeout, args.workers)
    except KeyboardInterrupt:
        print("\nScan interrupted by user.", file=sys.stderr)
        sys.exit(130)

    elapsed = time.perf_counter() - start

    if open_ports:
        for port in open_ports:
            print(f"Port {port}: open")
    else:
        print("No open ports found.")
    print(f"Total time: {elapsed:.2f}s")
