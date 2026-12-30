"""DeployDiff command line interface."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import compare, render_json, render_markdown, render_text

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deploy-diff",
        description="Compare error fingerprints in logs before and after a release.")
    parser.add_argument("before", help="Log file from before the release")
    parser.add_argument("after", help="Log file from after the release")
    parser.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    parser.add_argument("--output", "-o", help="Write the report to this file")
    parser.add_argument("--top", type=int, default=20,
                        help="Max fingerprints per section (default 20)")
    parser.add_argument("--no-redact", action="store_true",
                        help="Do not redact secrets/PII (not recommended for sharing)")
    parser.add_argument("--fail-on-new", action="store_true",
                        help="Exit 2 when new error/fatal fingerprints appear (CI gate)")
    return parser

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        before = Path(args.before).read_text(encoding="utf-8", errors="replace")
        after = Path(args.after).read_text(encoding="utf-8", errors="replace")
        report = compare(before, after, top=args.top, do_redact=not args.no_redact)
    except (OSError, ValueError) as exc:
        print(f"deploy-diff: {exc}", file=sys.stderr)
        return 1
    rendered = {"text": render_text, "markdown": render_markdown,
                "json": render_json}[args.format](report)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(rendered, end="")
    if args.fail_on_new and any(i["level"] in ("ERROR", "FATAL") for i in report.new):
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
