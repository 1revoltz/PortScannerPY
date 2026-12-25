"""Present scan results: a table for people, JSON for other programs.

Results are a dict of host -> list of {"port", "service", "banner"} dicts.
"""

import json

from rich.table import Table
from rich.text import Text


def build_table(host, entries, show_banners):
    """Build a rich table with the open ports of one host."""
    table = Table(title=Text(host), title_justify="left")
    table.add_column("PORT", justify="right", style="cyan", no_wrap=True)
    table.add_column("SERVICE", style="green", no_wrap=True)
    if show_banners:
        table.add_column("BANNER", overflow="fold")

    for entry in entries:
        # Text() keeps rich from reading markup: a banner such as "[red]" comes
        # from the network and must be shown literally
        row = [str(entry["port"]), Text(entry["service"])]
        if show_banners:
            row.append(Text(entry["banner"] or "-"))
        table.add_row(*row)

    return table


def print_results(console, results, show_banners):
    """Print one table per host, or a short message if nothing is open."""
    for host, entries in results.items():
        if entries:
            console.print(build_table(host, entries, show_banners))
        else:
            console.print(f"{host}: no open ports found.", highlight=False)


def write_json(path, results, elapsed):
    """Save the results to a file. Raises OSError if it cannot be written."""
    report = {
        "elapsed_seconds": round(elapsed, 2),
        "hosts": [{"host": host, "open_ports": entries} for host, entries in results.items()],
    }
    with open(path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)
        file.write("\n")
