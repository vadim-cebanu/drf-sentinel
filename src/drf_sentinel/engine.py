"""Glue: load project, run rules, apply suppressions and config filters."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import RULES, SEVERITY_ORDER, Finding
from .project import Project
from .rules import run_all

IGNORE_RE = re.compile(r"#\s*drf-sentinel:\s*ignore(?:\[([A-Za-z0-9_,\s]+)\])?")
IGNORE_FILE_RE = re.compile(r"#\s*drf-sentinel:\s*ignore-file\b")


@dataclass
class Options:
    exclude: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    min_severity: str = "low"
    include_low_confidence: bool = True
    include_tests: bool = False


@dataclass
class ScanResult:
    findings: list[Finding]
    files_scanned: int
    parse_errors: list[str]
    suppressed: int


def scan(root: Path, opts: Options) -> ScanResult:
    unknown = [r for r in opts.disable if r not in RULES]
    if unknown:
        raise ValueError(f"unknown rule id(s): {', '.join(unknown)}")
    project = Project.load(root, opts.exclude, opts.include_tests)
    lines_by_file = {f.rel: f.lines for f in project.files}
    out: list[Finding] = []
    suppressed = 0
    seen: set[tuple[str, str, int]] = set()
    for f in run_all(project):
        key = (f.rule_id, f.path, f.line)
        if key in seen:
            continue
        seen.add(key)
        if f.rule_id in opts.disable:
            continue
        if SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[opts.min_severity]:
            continue
        if f.confidence == "low" and not opts.include_low_confidence:
            continue
        if _suppressed(f, lines_by_file.get(f.path, [])):
            suppressed += 1
            continue
        out.append(f)
    out.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line, f.rule_id))
    return ScanResult(out, len(project.files), project.parse_errors, suppressed)


def _suppressed(f: Finding, lines: list[str]) -> bool:
    if any(IGNORE_FILE_RE.search(line) for line in lines[:5]):
        return True
    if not (1 <= f.line <= len(lines)):
        return False
    m = IGNORE_RE.search(lines[f.line - 1])
    if not m:
        return False
    if m.group(1) is None:
        return True
    codes = {c.strip().upper() for c in m.group(1).split(",") if c.strip()}
    return f.rule_id in codes
