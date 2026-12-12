"""agentypes-lint command line.

Exit codes: 0 no errors (or --exit-zero), 1 errors found, 2 usage or configuration error.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from .. import __version__
from ..rules import RULES
from .checker import lint
from .config import ConfigError, load_config
from .report import FORMATS, Format, render


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agentypes-lint",
        description="Check LLM-agent code for unsafe trust, prompt and approval patterns.",
    )
    p.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    p.add_argument("--format", choices=FORMATS, default="text", help="output format (default: text)")
    p.add_argument("--output", "-o", type=Path, help="write the report to a file instead of stdout")
    p.add_argument("--select", help="comma-separated codes or prefixes to enable (overrides config)")
    p.add_argument("--ignore", help="comma-separated codes or prefixes to disable (added to config)")
    p.add_argument("--config", type=Path, help="pyproject.toml to read (default: nearest one)")
    p.add_argument("--exit-zero", action="store_true", help="exit 0 even if errors are found")
    p.add_argument("--explain", metavar="CODE", help="describe a rule and exit")
    p.add_argument("--list-rules", action="store_true", help="list every rule and exit")
    p.add_argument("--version", action="version", version=f"agentypes-lint {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    if args.list_rules:
        for code in sorted(RULES):
            r = RULES[code]
            std = ", ".join([*r.owasp, *(f"CWE-{c}" for c in r.cwe)])
            print(f"{code}  {r.severity:<7}  {r.name:<30} {std}")
        return 0
    if args.explain:
        code = args.explain.upper()
        if code not in RULES:
            print(f"unknown rule {args.explain}", file=sys.stderr)
            return 2
        r = RULES[code]
        print(f"{r.code} {r.name} ({r.severity})\n\n{r.summary}\n")
        if r.owasp:
            print("OWASP Agentic Top 10:", ", ".join(r.owasp))
        if r.cwe:
            print("CWE:", ", ".join(f"CWE-{c}" for c in r.cwe))
        print("Docs:", r.help_uri)
        return 0

    try:
        cfg = load_config(args.config)
        if args.select:
            cfg.select = tuple(s.strip().upper() for s in args.select.split(",") if s.strip())
        if args.ignore:
            cfg.ignore = (*cfg.ignore, *(s.strip().upper() for s in args.ignore.split(",") if s.strip()))
    except (ConfigError, OSError) as e:
        print(f"agentypes-lint: {e}", file=sys.stderr)
        return 2

    findings = lint(args.paths, cfg)
    fmt: Format = args.format
    report = render(findings, fmt, root=cfg.root, version=__version__)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    elif report:
        print(report)
    has_errors = any(f.severity == "error" for f in findings)
    return 0 if args.exit_zero or not has_errors else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
