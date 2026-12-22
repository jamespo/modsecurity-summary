"""Command-line interface for modsec-summary."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .parser import parse_file
from .summary import build_summary, render, to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="modsec-summary",
        description="Summarise a ModSecurity audit log on the command line.",
    )
    parser.add_argument(
        "logfile",
        help="Path to the ModSecurity audit log (use '-' for stdin).",
    )
    parser.add_argument(
        "-n",
        "--top",
        type=int,
        default=10,
        metavar="N",
        help="Show the top N entries in each category (default: 10).",
    )
    parser.add_argument(
        "-j",
        "--json",
        action="store_true",
        help="Emit the summary as JSON instead of a text report.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colour in the text report.",
    )
    parser.add_argument(
        "-c",
        "--charts",
        action="store_true",
        help="Draw text charts in the terminal (requires the 'charts' extra: "
        "pip install 'modsec-summary[charts]').",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        transactions = parse_file(args.logfile)
        summary = build_summary(transactions)
    except FileNotFoundError:
        print(f"error: no such file: {args.logfile}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump(to_dict(summary, top=args.top), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0

    if args.charts:
        from .charts import ChartsUnavailable, render_charts

        try:
            render_charts(summary, top=args.top)
        except ChartsUnavailable as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    color = sys.stdout.isatty() and not args.no_color
    sys.stdout.write(render(summary, top=args.top, color=color))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
