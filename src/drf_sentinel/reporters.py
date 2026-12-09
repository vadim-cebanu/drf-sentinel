from __future__ import annotations

import json

from . import __version__
from .engine import ScanResult
from .models import RULES

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
HELP_URI = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"


def text(result: ScanResult) -> str:
    out = []
    for f in result.findings:
        conf = "  (low confidence)" if f.confidence == "low" else ""
        out.append(f"{f.path}:{f.line}: [{f.severity.upper()}] {f.rule_id} {f.rule.title}{conf}\n"
                   f"    {f.message}\n"
                   f"    OWASP: {f.rule.owasp}\n"
                   f"    Fix:   {f.rule.fix}")
    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in ("high", "medium", "low")}
    summary = (f"drf-sentinel {__version__}: {result.files_scanned} files, "
               f"{len(result.findings)} findings (high {counts['high']}, medium {counts['medium']}, "
               f"low {counts['low']})")
    if result.suppressed:
        summary += f", {result.suppressed} suppressed"
    out.append(summary)
    return "\n\n".join(out)


def to_json(result: ScanResult) -> str:
    return json.dumps({
        "tool": "drf-sentinel", "version": __version__,
        "files_scanned": result.files_scanned, "suppressed": result.suppressed,
        "parse_errors": result.parse_errors,
        "findings": [f.to_dict() for f in result.findings],
    }, indent=2)


def sarif(result: ScanResult) -> str:
    rules = [{
        "id": r.id,
        "name": r.id,
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": f"{r.title}. {r.owasp}"},
        "help": {"text": r.fix},
        "helpUri": HELP_URI,
        "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
        "properties": {"tags": ["security", r.owasp.split(" ")[0]]},
    } for r in RULES.values()]
    results = [{
        "ruleId": f.rule_id,
        "level": SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.message}. Fix: {f.rule.fix}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f.path},
            "region": {"startLine": max(1, f.line)},
        }}],
    } for f in result.findings]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "drf-sentinel", "version": __version__,
                                "informationUri": "https://github.com/vadim-cebanu/drf-sentinel",
                                "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
