from __future__ import annotations

from typing import List

from ..scanner import ScanResult

COLORS = {"critical": "1;97;41", "high": "1;31", "medium": "33", "low": "36", "dim": "2", "bold": "1"}


def render(result: ScanResult, color: bool = False, show_fix: bool = True) -> str:
    def c(style: str, text: str) -> str:
        return "\033[%sm%s\033[0m" % (COLORS[style], text) if color else text

    out: List[str] = []
    out.append(c("bold", "skill-vet") + " scanning " + result.target)
    out.append(c("dim", "%d files scanned" % result.files_scanned) + "\n")
    if not result.findings:
        out.append("No findings.")
    order: List[str] = []
    for f in result.findings:  # files appear in order of their worst finding
        if f.path not in order:
            order.append(f.path)
    for path in order:
        out.append(c("bold", path))
        for f in (x for x in result.findings if x.path == path):
            out.append("  %s  %s  line %d" % (c(f.severity, f.severity.upper().ljust(8)), f.rule_id, f.line))
            out.append("    " + f.message)
            if f.snippet:
                out.append(c("dim", "    > " + f.snippet))
            if show_fix:
                out.append("    fix: " + f.remediation)
        out.append("")
    counts = result.counts()
    summary = ", ".join("%d %s" % (counts[s], s) for s in ("critical", "high", "medium", "low"))
    out.append("Summary: %d finding(s): %s" % (len(result.findings), summary))
    if result.suppressed:
        out.append("%d finding(s) suppressed by allowlist (use --no-ignore to see them)" % len(result.suppressed))
    for n in result.notes:
        out.append(c("dim", "note: " + n))
    return "\n".join(out)
