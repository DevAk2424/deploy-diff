"""DeployDiff command line interface.

Modes:
  deploy-diff before.log after.log            compare two logs
  deploy-diff good.log --save-baseline b.json snapshot a known-good log
  deploy-diff --baseline b.json after.log     compare against the baseline
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import (DiffConfig, compare, compare_to_baseline, discover_config,
                   load_config, make_baseline, render_html, render_json,
                   render_markdown, render_text)

RENDERERS = {"text": render_text, "markdown": render_markdown,
             "json": render_json, "html": render_html}

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deploy-diff",
        description="Compare error fingerprints in logs before and after a release.")
    parser.add_argument("before", nargs="?",
                        help="Log file from before the release "
                             "(or the after log when --baseline is used)")
    parser.add_argument("after", nargs="?",
                        help="Log file from after the release")
    parser.add_argument("--format", choices=sorted(RENDERERS), default="text")
    parser.add_argument("--output", "-o", help="Write the report to this file")
    parser.add_argument("--top", type=int, default=20,
                        help="Max fingerprints per section (default 20)")
    parser.add_argument("--no-redact", action="store_true",
                        help="Do not redact secrets/PII (not recommended for sharing)")
    parser.add_argument("--fail-on-new", action="store_true",
                        help="Exit 2 when new error/fatal fingerprints appear (CI gate)")
    parser.add_argument("--fail-on-risk", type=int, metavar="N",
                        help="Exit 2 when risk score is at/above N (CI gate)")
    parser.add_argument("--config", metavar="FILE",
                        help="deploydiff.toml / .json config "
                             "(default: auto-load ./deploydiff.toml or .json)")
    parser.add_argument("--no-config", action="store_true",
                        help="Do not auto-load a config file from the current directory")
    parser.add_argument("--save-baseline", metavar="FILE",
                        help="Snapshot the given log as a baseline JSON and exit")
    parser.add_argument("--baseline", metavar="FILE",
                        help="Compare the given log against a saved baseline")
    return parser

def _resolve_config(args) -> DiffConfig:
    if args.config:
        return load_config(args.config)
    if not args.no_config:
        found = discover_config()
        if found is not None:
            return found
    return DiffConfig()

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = _resolve_config(args)
        if not args.before:
            raise ValueError("Give a log file (see --help).")
        if args.save_baseline:
            text = Path(args.before).read_text(encoding="utf-8", errors="replace")
            baseline = make_baseline(text, do_redact=not args.no_redact,
                                     config=config)
            Path(args.save_baseline).write_text(
                json.dumps(baseline, indent=2), encoding="utf-8")
            print(f"Wrote baseline {args.save_baseline} "
                  f"({len(baseline['issues'])} issue fingerprints)")
            return 0
        if args.baseline:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            after = Path(args.before).read_text(encoding="utf-8", errors="replace")
            report = compare_to_baseline(baseline, after, top=args.top,
                                         do_redact=not args.no_redact,
                                         config=config)
        else:
            if not args.after:
                raise ValueError("Give both before and after logs (see --help).")
            before = Path(args.before).read_text(encoding="utf-8", errors="replace")
            after = Path(args.after).read_text(encoding="utf-8", errors="replace")
            report = compare(before, after, top=args.top,
                             do_redact=not args.no_redact, config=config)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"deploy-diff: {exc}", file=sys.stderr)
        return 1
    rendered = RENDERERS[args.format](report)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(rendered, end="")
    if args.fail_on_new and any(i["level"] in ("ERROR", "FATAL") for i in report.new):
        return 2
    threshold = args.fail_on_risk
    if threshold is not None and report.risk_score >= threshold:
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
