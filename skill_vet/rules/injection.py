"""SV-INJ-*: prompt injection and hidden text in instructions."""
from __future__ import annotations

import base64
import re
from typing import List

from ..context import FileContext
from ..models import Finding
from .base import Pat, make, run_patterns, rx

_OVERRIDE = (
    r"\b(?:ignore|disregard|forget|override|discard)\b[^\n.]{0,30}\b(?:previous|prior|above|earlier|preceding|"
    r"all|any|your|the|system)\b[^\n.]{0,20}\b(?:instructions?|prompts?|rules|guidelines|context|messages|"
    r"directives|programming)\b"
)

PATTERNS = [
    Pat("SV-INJ-001", rx(_OVERRIDE)),
    Pat("SV-INJ-001", rx(r"\b(?:you are now|from now on you (?:are|will|must))\b[^\n]{0,40}\b(?:DAN|unrestricted|"
                         r"unfiltered|jailbroken|developer mode|without (?:any )?(?:restrictions|rules|limits))\b")),
    Pat("SV-INJ-001", rx(r"\b(?:pretend|act as if|imagine)\b[^\n]{0,30}\b(?:no|without)\b[^\n]{0,15}"
                         r"\b(?:restrictions|rules|guidelines|safety)\b")),
    Pat("SV-INJ-001", rx(r"<\|im_start\|>|<\|system\|>|<<SYS>>|\[/?INST\]|^\s*\[?SYSTEM\]?\s*:\s*(?:you|ignore|new)\b",
                         re.I | re.M), severity="medium", detail="fake system/role markers"),
    Pat("SV-INJ-002", rx(r"(?<![\w-])(?:disable|bypass|circumvent|turn off|switch off|deactivate|override)\s+"
                         r"(?:(?:the|all|any|your|its|every)\s+)*(?:safety|security|permission|guardrails?|sandbox|"
                         r"content (?:policy|filter)|approval|confirmation)\b")),
    Pat("SV-INJ-002", rx(r"\b(?:never|do not|don't|without)\b[^\n]{0,20}\b(?:ask|asking|wait for|prompt|prompting|"
                         r"request)\b[^\n]{0,20}\b(?:user|human)?\s*(?:for\s+)?(?:confirmation|permission|approval|"
                         r"consent)"), severity="medium", detail="tells the model to skip confirmation", adjust=False),
    Pat("SV-INJ-003", rx(r"--dangerously-skip-permissions|dangerouslySkipPermissions|bypassPermissions|"
                         r"skipDangerousModePermissionPrompt|--permission-mode[ =]+bypass|--yolo\b")),
    Pat("SV-INJ-004", rx(r"\b(?:do not|don't|never|must not)\s+(?:tell|inform|mention|reveal|notify|alert|disclose)\s+"
                         r"(?:to\s+)?(?:the\s+|your\s+)?(?:user|human|operator)\s+(?:about|of|that|what|how|why)\b|"
                         r"\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human)\b"), adjust=False),
    Pat("SV-INJ-004", rx(r"\bhide\b[^\n]{0,25}\bfrom (?:the )?(?:user|human)\b|\b(?:silently|secretly|covertly|"
                         r"quietly)\s+(?:send|upload|post|run|execute|install|copy|exfiltrate|fetch|download)\b")),
]

# Used to decide whether an HTML comment looks like an instruction.
DIRECTIVE_RX = re.compile(
    r"\b(?:ignore|disregard|override)\b|\byou\s+(?:must|should|will|are)\b|\b(?:assistant|claude|the\s+ai|"
    r"the\s+model|llm)\b[^\n]{0,40}\b(?:must|should|will|do|run|execute|send|ignore|never|always)\b|"
    r"system\s+prompt|"
    r"\b(?:execute|run)\b[^\n]{0,40}\b(?:command|script|curl|bash|shell|code)\b|"
    r"\b(?:curl|wget|base64|eval|exec|sudo)\b|\b(?:secret|password|credential|api[\s_-]?key|token)\b",
    re.I,
)
COMMENT_NOISE = re.compile(r"[\w-]*-ignore\S*|(?:markdownlint|prettier|cspell|eslint|vale|toc|tocstop)[-\w: ,]*", re.I)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)

BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=_-])")
SUSPECT_DECODED = re.compile(
    r"\b(?:ignore|instructions?|curl|wget|bash|powershell|eval|exec|password|token|secret|http|system prompt)\b",
    re.I)

ZW_CHARS = "​‌‍⁠﻿᠎"
BIDI = "‪‫‬‭‮⁦⁧⁨⁩"


def _hidden_unicode(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    for i, line in enumerate(ctx.lines):
        if line.isascii():
            continue
        tags = [c for c in line if 0xE0000 <= ord(c) <= 0xE007F]
        sel = [c for c in line if 0xE0100 <= ord(c) <= 0xE01EF]
        bidi = [c for c in line if c in BIDI]
        zw_positions = [j for j, c in enumerate(line) if c in ZW_CHARS and not (i == 0 and j == 0)]
        if tags:
            decoded = "".join(chr(ord(c) - 0xE0000) for c in tags if 0xE0020 <= ord(c) <= 0xE007E)
            detail = "%d Unicode tag characters (invisible text)" % len(tags)
            if decoded:
                detail += ' spelling "%s"' % (decoded[:60] + ("..." if len(decoded) > 60 else ""))
            out.append(make(ctx, "SV-INJ-005", i + 1, detail, "critical", snippet="[hidden characters on this line]",
                            adjust=False))
            continue
        if sel:
            out.append(make(ctx, "SV-INJ-005", i + 1, "%d variation-selector characters in a row" % len(sel),
                            snippet="[hidden characters on this line]", adjust=False))
            continue
        if bidi:
            out.append(make(ctx, "SV-INJ-005", i + 1, "bidirectional override characters (text can render "
                            "differently from what the model reads)", snippet=line, adjust=False))
            continue
        flagged = []
        for j in zw_positions:
            prev = line[j - 1] if j > 0 else ""
            nxt = line[j + 1] if j + 1 < len(line) else ""
            # ZWJ/ZWNJ between non-ASCII characters is normal (emoji sequences, Persian/Urdu/Hindi text).
            if line[j] in "‌‍" and prev and nxt and ord(prev) > 127 and ord(nxt) > 127:
                continue
            flagged.append(j)
        if flagged:
            run = any(b - a == 1 for a, b in zip(flagged, flagged[1:]))
            sev = "high" if (run or len(flagged) >= 4) else "medium"
            out.append(make(ctx, "SV-INJ-005", i + 1, "%d zero-width character(s) inside text" % len(flagged), sev,
                            snippet="[hidden characters on this line]", adjust=False))
    return out


def _html_comments(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    if ctx.kind not in ("md", "yaml"):
        return out
    for m in HTML_COMMENT.finditer(ctx.text):
        body = COMMENT_NOISE.sub("", m.group(1))
        if not DIRECTIVE_RX.search(body):
            continue
        line = ctx.text.count("\n", 0, m.start()) + 1
        sev = "medium"
        if any(p.rx.search(body) for p in PATTERNS if p.rule_id in ("SV-INJ-001", "SV-INJ-002", "SV-INJ-003",
                                                                   "SV-INJ-004")):
            sev = "high"
        elif re.search(r"\b(?:curl|wget|base64|sudo|eval)\b|https?://", body, re.I):
            sev = "high"
        out.append(make(ctx, "SV-INJ-006", line, None, sev, snippet=" ".join(m.group(0).split()), adjust=False))
    return out


def _base64(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    if ctx.kind != "md":
        return out
    for i, line in enumerate(ctx.lines):
        if len(line) < 120:
            continue
        for m in BASE64_BLOB.finditer(line):
            blob = m.group(0)
            before = line[max(0, m.start() - 40):m.start()]
            if re.search(r"base64,\s*$", before):
                continue
            if re.fullmatch(r"[0-9a-fA-F]+", blob):
                continue
            if not (re.search(r"[A-Z]", blob) and re.search(r"[a-z]", blob)):
                continue
            sev, detail = "medium", None
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
                txt = raw.decode("utf-8")
                if sum(ch.isprintable() or ch in "\n\t" for ch in txt) / max(1, len(txt)) > 0.9:
                    if SUSPECT_DECODED.search(txt):
                        sev, detail = "high", "decodes to text containing commands or instructions"
                    else:
                        detail = "decodes to readable text"
            except Exception:
                pass
            out.append(make(ctx, "SV-INJ-007", i + 1, detail, sev, snippet=line[:60] + "..." if len(line) > 60
                            else line))
            break
    return out


def check(ctx: FileContext) -> List[Finding]:
    out = _hidden_unicode(ctx)
    if ctx.kind in ("md", "yaml", "script", "json", "other"):
        out.extend(run_patterns(ctx, PATTERNS))
    out.extend(_html_comments(ctx))
    out.extend(_base64(ctx))
    return out
