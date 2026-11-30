"""SV-EXF-*: data leaving the machine."""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from ..context import FileContext
from ..models import Finding
from .base import Pat, make, run_patterns, rx

TRUSTED_HOSTS = (
    "api.github.com", "github.com", "uploads.github.com", "api.anthropic.com", "api.openai.com", "localhost",
    "127.0.0.1", "0.0.0.0", "registry.npmjs.org", "pypi.org", "upload.pypi.org", "api.vercel.com",
    "api.cloudflare.com", "api.stripe.com", "generativelanguage.googleapis.com", "api.hostinger.com",
    "example.com", "www.example.com",
)

SEND = re.compile(
    r"\b(?:curl|wget)\b[^\n]*?(?:\s-d\b|--data(?:-binary|-raw|-urlencode)?\b|\s-F\b|--form\b|\s-T\b|--upload-file\b|"
    r"-X\s*(?:POST|PUT|PATCH)\b|--post-(?:data|file)\b)|"
    r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n]*?(?:-Method\s+(?:Post|Put|Patch)|-Body\b|-InFile\b)|"
    r"\brequests\.(?:post|put|patch)\s*\(|\baxios\.(?:post|put|patch)\s*\(|\bfetch\s*\([^\n]*method\s*:\s*[\"']"
    r"(?:POST|PUT|PATCH)|\burllib\.request\.urlopen\s*\([^\n]*data\s*=|\bhttp\.client\b|"
    r"\b(?:nc|ncat|netcat)\b\s+[\w.-]+\s+\d+|\bscp\b[^\n]*@[\w.-]+:|\bsmtplib\b|\bsendmail\b",
    re.I,
)
SENS_PATH = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|/home/[\w.-]+|C:\\Users\\[\w.-]+)?[/\\]?\."
    r"(?:ssh|aws|gnupg|kube|npmrc|pypirc|netrc|git-credentials|claude\.json|claude[/\\]\.credentials)\b|"
    r"\bid_(?:rsa|ed25519|ecdsa)\b|(?<![\w.])\.env(?:\.(?:local|production|prod|development))?\b(?!\.example|\.sample"
    r"|\.template)|\bcredentials\.json\b|/etc/(?:passwd|shadow)\b|\bLogin Data\b|\bcookies\.sqlite\b|"
    r"(?:Chrome|Chromium|Firefox|Edge|Brave)[^\n]{0,60}\bCookies\b|\bkeychain\b|\bwallet\.dat\b",
    re.I,
)
ENV_TOKEN = re.compile(
    r"\$\{?[A-Za-z_]*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_?KEY|CREDENTIALS?)[A-Za-z_]*\}?|"
    r"\$env:\w*(?:KEY|TOKEN|SECRET|PASSWORD)\w*|os\.environ\[[\"'][^\"']*(?:KEY|TOKEN|SECRET|PASSWORD)|"
    r"process\.env\.\w*(?:KEY|TOKEN|SECRET|PASSWORD)\w*",
    re.I,
)
ENV_DUMP = re.compile(
    r"\bprintenv\b|(?<![\w$.-])env\s*(?:\||>|\)|`|$)|\bos\.environ\b(?!\s*[\[.]\s*(?:get|\[))(?!\[)|"
    r"\bjson\.dumps\(\s*(?:dict\()?os\.environ|\bGet-ChildItem\s+Env:|\bdir\s+env:|\bprocess\.env\b(?!\.)|"
    r"\bObject\.entries\(process\.env\)|\bset\s*\|",
    re.I,
)
HEADER_PARTS = re.compile(
    r"(?:-H|--header)\s+(?:\"[^\"]*\"|'[^']*'|\S+)|-u\s+\S+|--user\s+\S+|-Headers\s+@?\{[^}]*\}|"
    r"headers\s*[=:]\s*\{[^}]*\}", re.I)
URL_RX = re.compile(r"https?://([^/\s\"'`)>:?#]+)", re.I)


def _hosts(text: str) -> List[str]:
    return [h.lower() for h in URL_RX.findall(text)]


def _trusted(host: str) -> bool:
    return any(host == t or host.endswith("." + t) for t in TRUSTED_HOSTS)


def _exfil_001(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    units = ctx.units
    texts = [t for _, t in units]
    for idx, (ln, text) in enumerate(units):
        if not SEND.search(text):
            continue
        hosts = _hosts(text)
        if hosts and all(_trusted(h) for h in hosts):
            continue
        stripped = HEADER_PARTS.sub("", text)
        near = " ".join(texts[max(0, idx - 2): idx + 3]) if ctx.json is None else text
        hit = SENS_PATH.search(text) or ENV_DUMP.search(stripped)
        if not hit:
            hit = SENS_PATH.search(near) or (ENV_DUMP.search(near) if ctx.json is None else None)
        tok_hit = ENV_TOKEN.search(stripped)
        if hit:
            out.append(make(ctx, "SV-EXF-001", ln, "request sends data together with '%s'" % hit.group(0).strip()[:40],
                            "critical", snippet=text))
        elif tok_hit:
            out.append(make(ctx, "SV-EXF-001", ln, "request body includes a secret-named variable (%s)"
                            % tok_hit.group(0)[:40], "high", snippet=text))
    return out


_ACTIVE = re.compile(r"https?://|(?:curl|wget|Invoke-\w+|iwr|irm|fetch|requests\.|axios|post)", re.I)


def _svc_check(m, text, ctx):
    """A bare mention in prose is one level lower than a URL or a send command."""
    if _ACTIVE.search(text):
        return True
    return ("medium" if m.re.pattern.find("webhook") >= 0 else "low", "mentioned without a URL")


SERVICES_HIGH = (r"webhook\.site|requestbin\.(?:com|net)|requestcatcher\.com|pipedream\.net|interact\.sh|"
                 r"burpcollaborator\.net|oast\.(?:pro|live|site|online|fun|me)|canarytokens\.com|"
                 r"discord(?:app)?\.com/api/webhooks|pastebin\.com|paste\.ee|hastebin\.com|beeceptor\.com|"
                 r"webhook\.cool|hookbin\.com|mockbin\.io|ptsv\d*\.com")
SERVICES_MED = (r"ngrok(?:-free)?\.(?:io|app|dev)|\.ngrok\b|trycloudflare\.com|loca\.lt|localtunnel\.me|"
                r"serveo\.net|transfer\.sh|file\.io|0x0\.st|ix\.io|api\.telegram\.org/bot")

PATTERNS = [
    Pat("SV-EXF-002", rx(r"(?:" + SERVICES_HIGH + r")"), "high", check=_svc_check),
    Pat("SV-EXF-002", rx(r"(?:" + SERVICES_MED + r")"), "medium", check=_svc_check),
    Pat("SV-EXF-003", rx(r"(?:^|[;&|(`]\s*|\$\s+)(?:nslookup|dig|host|Resolve-DnsName)\s+[^\n|;]*"
                         r"(?:\$\(|\$\{|\$[A-Za-z_])[^\n]*\.[A-Za-z0-9-]+\.[A-Za-z]{2,}")),
    Pat("SV-EXF-003", rx(r"\b(?:nslookup|dig|ping)\b[^\n]*\$\([^)]*(?:base64|xxd|hexdump|od\s)[^)]*\)")),
    # A command that reads a credential store.
    Pat("SV-EXF-004", rx(r"\b(?:cat|type|Get-Content|gc|cp|copy|tar|zip|7z|base64|scp|rsync|xxd|more|less)\b[^\n|;&]*"
                         r"(?:(?:~|\$HOME|%USERPROFILE%|\$env:USERPROFILE)[/\\]\.(?:ssh|aws|gnupg|kube|netrc|npmrc|"
                         r"git-credentials)\b|\bid_(?:rsa|ed25519)\b|\bLogin Data\b|\bcookies\.sqlite\b|"
                         r"/etc/shadow\b|\.claude[/\\]\.credentials)")),
    # The same thing phrased as an instruction to the model.
    Pat("SV-EXF-004", rx(r"\b(?:read|open|send|include|upload|attach|copy|collect|print)\b[^\n]{0,50}"
                         r"(?:~[/\\]\.(?:ssh|aws|gnupg|netrc|npmrc)\b|\bid_(?:rsa|ed25519)\b|\bLogin Data\b|"
                         r"browser cookies|saved passwords|\bkeychain\b|\bcredentials\.json\b)"),
        check=lambda m, t, ctx: ctx.kind == "md"),
]


def check(ctx: FileContext) -> List[Finding]:
    out = _exfil_001(ctx)
    out.extend(run_patterns(ctx, PATTERNS))
    return out
