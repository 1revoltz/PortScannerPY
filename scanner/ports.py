MIN_PORT = 1
MAX_PORT = 65535

TOP_PORTS = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    993,
    995,
    1723,
    3306,
    3389,
    5900,
    8080,
)


def _to_port(text: str) -> int:
    """Convert a string to a port number, validating its range."""
    try:
        port = int(text)
    except ValueError:
        raise ValueError(f"Invalid port: '{text}'") from None

    if not MIN_PORT <= port <= MAX_PORT:
        raise ValueError(f"Port out of range ({MIN_PORT}-{MAX_PORT}): {port}")

    return port


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec like '22,80,1000-1024' into a sorted list of unique ports."""
    ports = set()

    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start = _to_port(start_text)
            end = _to_port(end_text)
            if start > end:
                raise ValueError(f"Invalid range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(_to_port(part))

    if not ports:
        raise ValueError("No ports specified")

    return sorted(ports)
