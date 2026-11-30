from __future__ import annotations

import json

from .. import __version__
from ..scanner import ScanResult


def render(result: ScanResult) -> str:
    doc = {
        "tool": "skill-vet",
        "version": __version__,
        "target": result.target,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "summary": result.counts(),
        "suppressed_count": len(result.suppressed),
        "findings": [f.to_dict() for f in result.findings],
        "notes": result.notes,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)
