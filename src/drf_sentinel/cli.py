"""Command line entry point: drf-sentinel [PATH] [options]"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, reporters
from .engine import Options, scan
from .models import RULES, SEVERITY_ORDER

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def load_config(root: Path) -> dict:
    """[tool.drf-sentinel] from pyproject.toml in the scanned folder (if present)."""
    pp = root / "pyproject.toml"
    if not pp.is_file():
        return {}
    try:
        data = tomllib.loads(pp.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError) as e:
        raise ValueError(f"cannot read {pp}: {e}") from e
    cfg = data.get("tool", {}).get("drf-sentinel", {})
    if not isinstance(cfg, dict):
        raise ValueError("[tool.drf-sentinel] must be a table")
    return cfg


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="drf-sentinel",
                                description="Static security checks for Django REST Framework projects.")
    p.add_argument("path", nargs="?", default=".", help="project folder (default: .)")
    p.add_argument("--format", choices=["text", "json", "sarif"], default=None)
    p.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    p.add_argument("--fail-on", choices=["low", "medium", "high", "none"], default=None,
                   help="exit 1 if a finding of this severity or higher exists (default: high)")
    p.add_argument("--min-severity", choices=["low", "medium", "high"], default=None,
                   help="hide findings below this severity (default: low)")
    p.add_argument("--exclude", action="append", default=None,
                   help="glob of paths to skip (repeatable), e.g. 'tests/*'")
    p.add_argument("--disable", action="append", default=None, help="rule id to disable (repeatable)")
    p.add_argument("--include-tests", action="store_true",
                   help="also scan test files (test_*.py, tests/ ...), skipped by default")
    p.add_argument("--no-low-confidence", action="store_true", help="hide low-confidence findings")
    p.add_argument("--list-rules", action="store_true", help="print all rules and exit")
    p.add_argument("--version", action="version", version=f"drf-sentinel {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_rules:
        for r in RULES.values():
            print(f"{r.id}  [{r.severity}]  {r.title}  ({r.owasp})")
        return EXIT_OK

    root = Path(args.path)
    if not root.is_dir():
        print(f"drf-sentinel: error: '{root}' is not a directory", file=sys.stderr)
        return EXIT_ERROR

    try:
        cfg = load_config(root)
        fmt = args.format or cfg.get("format", "text")
        fail_on = args.fail_on or cfg.get("fail-on", "high")
        min_sev = args.min_severity or cfg.get("min-severity", "low")
        if fmt not in ("text", "json", "sarif"):
            raise ValueError(f"invalid format '{fmt}'")
        if fail_on not in (*SEVERITY_ORDER, "none"):
            raise ValueError(f"invalid fail-on '{fail_on}'")
        if min_sev not in SEVERITY_ORDER:
            raise ValueError(f"invalid min-severity '{min_sev}'")
        opts = Options(
            exclude=list(cfg.get("exclude", [])) + (args.exclude or []),
            disable=[d.upper() for d in list(cfg.get("disable", [])) + (args.disable or [])],
            min_severity=min_sev,
            include_low_confidence=not (args.no_low_confidence or cfg.get("no-low-confidence", False)),
            include_tests=args.include_tests or bool(cfg.get("include-tests", False)),
        )
        result = scan(root, opts)
    except ValueError as e:
        print(f"drf-sentinel: error: {e}", file=sys.stderr)
        return EXIT_ERROR

    for err in result.parse_errors:
        print(f"drf-sentinel: warning: skipped unparsable file {err}", file=sys.stderr)

    report = {"text": reporters.text, "json": reporters.to_json, "sarif": reporters.sarif}[fmt](result)
    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
    else:
        print(report)

    if fail_on == "none":
        return EXIT_OK
    threshold = SEVERITY_ORDER[fail_on]
    return EXIT_FINDINGS if any(SEVERITY_ORDER[f.severity] >= threshold for f in result.findings) else EXIT_OK
