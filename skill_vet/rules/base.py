"""Helpers shared by rule modules."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Pattern, Tuple, Union

from ..context import FileContext
from ..models import Finding
from .catalog import RULES

CheckResult = Union[None, bool, Tuple[Optional[str], Optional[str]]]


def make(ctx: FileContext, rule_id: str, line: int, detail: Optional[str] = None,
         severity: Optional[str] = None, snippet: Optional[str] = None, adjust: bool = True) -> Finding:
    rule = RULES[rule_id]
    sev = severity or rule.severity
    note = None
    if adjust:
        sev, note = ctx.adjust(line, sev)
    msg = rule.title
    if detail:
        msg += ": " + detail
    if note:
        msg += " (" + note + ")"
    return Finding(rule_id, sev, msg, ctx.rel, line, ctx.snippet(line, snippet), rule.remediation, rule.family)


@dataclass
class Pat:
    rule_id: str
    rx: Pattern
    severity: Optional[str] = None
    detail: Optional[str] = None
    # check(match, text, ctx) -> None/False to skip, True to keep, or (severity, detail) override
    check: Optional[Callable[[re.Match, str, FileContext], CheckResult]] = None
    adjust: bool = True  # allow the warning-context downgrade


def run_patterns(ctx: FileContext, pats: Iterable[Pat]) -> List[Finding]:
    out: List[Finding] = []
    for ln, text in ctx.units:
        for p in pats:
            m = p.rx.search(text)
            if not m:
                continue
            sev, detail = p.severity, p.detail
            if p.check:
                r = p.check(m, text, ctx)
                if r is None or r is False:
                    continue
                if isinstance(r, tuple):
                    sev = r[0] or sev
                    detail = r[1] or detail
            out.append(make(ctx, p.rule_id, ln, detail, sev, snippet=text, adjust=p.adjust))
    return out


def rx(pattern: str, flags: int = re.I) -> Pattern:
    return re.compile(pattern, flags)
