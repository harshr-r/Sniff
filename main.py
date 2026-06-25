"""Command-line entry point for the sniff packet sniffer."""

from __future__ import annotations

import argparse
import logging
from typing import Iterable, Optional

from core import SnifferEngine
from exceptions import SniffError


def configure_logging() -> None:
    """Configure production-friendly logging with timestamps and levels."""

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="sniff",
        description="Unix raw packet sniffer for IPv4/TCP/UDP traffic.",
    )
    parser.add_argument(
        "-i",
        "--interface",
        default=None,
        help="Optional network interface name to bind to.",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Stop after capturing this many packets. Zero means unlimited.",
    )
    return parser


def main(argv: Optional[Iterable[str]] = None) -> int:
    """Run the sniffer from the command line.

    Args:
        argv: Optional iterable of CLI arguments for testing.

    Returns:
        Zero on success and non-zero on unrecoverable errors.
    """

    configure_logging()
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        engine = SnifferEngine(interface=args.interface, count=args.count)
        engine.start()
        return 0
    except SniffError as exc:
        logging.getLogger(__name__).error("sniff failed: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())