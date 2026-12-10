"""``python3 -m nightwatch.agent ship|respond --config FILE`` (standard library only)."""

from __future__ import annotations

import argparse
import logging
import sys
from typing import List, Optional


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="nightwatch-agent", description="Nightwatch host agents")
    ap.add_argument("command", choices=["ship", "respond"])
    ap.add_argument("--config", required=True, help="JSON config file")
    ap.add_argument("--once", action="store_true", help="run a single cycle and exit")
    ap.add_argument("--interval", type=float, default=None, help="poll interval in seconds")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(name)s: %(message)s")
    if args.command == "ship":
        from .shipper import main as ship
        return ship(args.config, once=args.once, interval=args.interval or 2.0)
    from .responder import main as respond
    return respond(args.config, once=args.once, interval=args.interval or 5.0)


if __name__ == "__main__":
    sys.exit(main())
