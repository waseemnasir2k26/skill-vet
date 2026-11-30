"""SARIF 2.1.0 output for GitHub code scanning."""
from __future__ import annotations

import json

from .. import __version__
from ..rules.catalog import RULES
from ..scanner import ScanResult

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}


def render(result: ScanResult, base_uri: str = "") -> str:
    rules = []
    index = {}
    for i, (rid, r) in enumerate(sorted(RULES.items())):
        index[rid] = i
        rules.append({
            "id": rid,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.title + ". " + r.remediation},
            "help": {"text": r.remediation},
            "defaultConfiguration": {"level": LEVEL[r.severity]},
            "properties": {"tags": ["security", r.family], "security-severity": SECURITY_SEVERITY[r.severity]},
        })
    results = []
    for f in result.findings:
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": LEVEL[f.severity],
            "message": {"text": "%s Fix: %s" % (f.message, f.remediation)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": (base_uri.rstrip("/") + "/" + f.path) if base_uri else f.path},
                    "region": {"startLine": max(1, f.line)},
                }
            }],
            "properties": {"severity": f.severity, "security-severity": SECURITY_SEVERITY[f.severity]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "skill-vet",
                "version": __version__,
                "informationUri": "https://github.com/waseemnasir2k26/skill-vet",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
