import argparse
import sys
import time

from rich.console import Console

from .banner import grab_banners, service_name
from .core import scan_ports_async, scan_ports_threaded
from .output import print_results, write_json
from .ports import parse_ports, TOP_PORTS
from .targets import discover_hosts, expand_target, is_network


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
    parser.add_argument("target", help="hostname, IPv4 address or CIDR network to scan")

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
    parser.add_argument(
        "-b", "--banners",
        action="store_true",
        help="connect to open ports again and show what they answer",
    )
    parser.add_argument(
        "--banner-timeout",
        type=positive_float,
        default=3.0,
        metavar="SECONDS",
        help="how long to wait for each banner (default: 3.0)",
    )
    parser.add_argument(
        "--no-discovery",
        action="store_true",
        help="scan every address of a network, even those that seem down",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="FILE",
        help="also save the results as JSON (overwrites FILE)",
    )
    return parser


def scan_host(host, ports, args):
    """Scan one host and return a list of dicts describing its open ports."""
    scan = scan_ports_async if args.mode == "async" else scan_ports_threaded
    open_ports = scan(host, ports, args.timeout, args.workers)

    banners = {}
    if args.banners:
        banners = grab_banners(host, open_ports, args.banner_timeout, args.workers)

    return [
        {"port": port, "service": service_name(port), "banner": banners.get(port)}
        for port in open_ports
    ]


def main():
    args = build_parser().parse_args()

    # --top-ports wins when given; otherwise args.ports holds -p or its default
    ports = TOP_PORTS[:args.top_ports] if args.top_ports else args.ports

    try:
        hosts = expand_target(args.target)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    console = Console()
    start = time.perf_counter()

    # Ctrl+C -> KeyboardInterrupt; 130 is the standard "interrupted" exit code
    try:
        # A single host was chosen on purpose, so it is scanned even if it seems down
        if is_network(args.target) and not args.no_discovery:
            total = len(hosts)
            print(f"Looking for live hosts among {total} addresses...")
            hosts = discover_hosts(hosts, args.timeout, args.workers)
            print(f"{len(hosts)} of {total} addresses answered.")

        results = {}
        for host in hosts:
            print(f"Scanning {host} ({len(ports)} ports, {args.mode}, {args.workers} workers)...")
            results[host] = scan_host(host, ports, args)
    except KeyboardInterrupt:
        print("\nScan interrupted by user.", file=sys.stderr)
        sys.exit(130)

    elapsed = time.perf_counter() - start

    print_results(console, results, args.banners)
    print(f"Total time: {elapsed:.2f}s")

    # Saved last, so a bad path never hides results that are already on screen
    if args.output:
        try:
            write_json(args.output, results, elapsed)
        except OSError as e:
            print(f"Error: could not write '{args.output}': {e.strerror}", file=sys.stderr)
            sys.exit(1)
        print(f"Results saved to {args.output}")
