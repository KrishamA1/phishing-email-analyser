"""Command-line interface: python -m phishscan EMAIL.eml [EMAIL.eml ...]"""

import argparse
import glob
import sys
from pathlib import Path

from . import report
from .analysis import analyse
from .parser import parse_file


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="phishscan", description="Analyse saved emails (.eml) for signs of "
                                "phishing. Links are never visited and attachments are never opened.")
    p.add_argument("emails", nargs="+", help=".eml files (wildcards allowed)")
    p.add_argument("--json", action="store_true", help="print results as JSON")
    p.add_argument("--html", metavar="FILE", help="write an HTML report (one email only)")
    p.add_argument("--iocs", metavar="FILE", help="write all indicators of compromise to a CSV file")
    p.add_argument("--no-colour", action="store_true")
    args = p.parse_args(argv)

    files = []
    for pattern in args.emails:
        files += sorted(glob.glob(pattern)) or [pattern]
    results = []
    for path in files:
        if not Path(path).is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 2
        e = parse_file(path)
        r = analyse(e)
        results.append((path, e, r))
        if args.json:
            print(report.to_json(path, e, r))
        else:
            print(report.console(path, e, r, colour=not args.no_colour and sys.stdout.isatty()))

    if args.html:
        if len(results) != 1:
            print("error: --html works with one email at a time", file=sys.stderr)
            return 2
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_text(report.to_html(*results[0]), encoding="utf-8")
        print(f"HTML report written to {args.html}")
    if args.iocs:
        Path(args.iocs).parent.mkdir(parents=True, exist_ok=True)
        Path(args.iocs).write_text(report.iocs_csv(results), encoding="utf-8", newline="")
        print(f"Indicators of compromise written to {args.iocs}")

    return 1 if any(r.verdict == "Likely phishing" for _, _, r in results) else 0
