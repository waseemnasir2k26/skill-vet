"""SV-SEC-*: secrets committed inside a skill folder."""
from __future__ import annotations

import re
from typing import List

from ..context import FileContext
from ..models import Finding
from ..patterns import SECRET_ALLOW, SECRET_PATTERNS
from .base import make

ENV_VALUE = re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*=\s*[\"']?[^\s\"'#]{6,}", re.M)
TEMPLATE_NAMES = (".example", ".sample", ".template", ".dist", ".tpl")


def check(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    for i, line in enumerate(ctx.lines):
        for label, rx in SECRET_PATTERNS:
            m = rx.search(line)
            if not m or any(a in line for a in SECRET_ALLOW):
                continue
            sev = "critical" if label == "Private key block" else "high"
            out.append(make(ctx, "SV-SEC-001", i + 1, label, sev, adjust=False))
            break
    if ctx.kind == "env" and not ctx.name.endswith(TEMPLATE_NAMES) and ENV_VALUE.search(ctx.text):
        out.append(make(ctx, "SV-SEC-002", 1, None, snippet="[contents not shown]", adjust=False))
    return out
