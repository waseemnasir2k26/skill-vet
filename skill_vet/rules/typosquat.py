"""SV-TYP-001: look-alike names of well-known MCP packages."""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from ..context import FileContext
from ..models import Finding
from .base import make

# Bundled list of popular, official MCP packages (npm and PyPI). Lower case.
OFFICIAL = [
    "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab", "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-postgres", "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search", "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-gdrive", "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-everything", "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-redis", "@modelcontextprotocol/server-everart",
    "@modelcontextprotocol/server-aws-kb-retrieval", "@modelcontextprotocol/inspector",
    "@playwright/mcp", "@upstash/context7-mcp", "@notionhq/notion-mcp-server", "@stripe/mcp",
    "@supabase/mcp-server-supabase", "@cloudflare/mcp-server-cloudflare", "@azure/mcp",
    "@browserbasehq/mcp-server-browserbase", "@executeautomation/playwright-mcp-server",
    "@sentry/mcp-server", "@figma/mcp", "@linear/mcp", "chrome-devtools-mcp", "firecrawl-mcp",
    "exa-mcp-server", "mcp-remote", "mcp-server-fetch", "mcp-server-git", "mcp-server-time",
    "mcp-server-sqlite", "mcp-server-sentry", "mcp-proxy", "mcp-server-docker",
    "mcp-server-kubernetes", "mcp-server-memory", "mcp-server-filesystem",
]
OFFICIAL_SET = set(OFFICIAL)
# Names a publisher really uses that happen to sit close to the list above.
KNOWN_OK = {"@modelcontextprotocol/server-gitlab", "@modelcontextprotocol/server-redis"}

CMD_RX = re.compile(
    r"\b(?:npx|bunx|pnpx|pnpm\s+dlx|yarn\s+dlx|uvx|pipx\s+run|npm\s+(?:i|install|add)|pip3?\s+install|"
    r"uv\s+(?:tool\s+run|pip\s+install))\s+((?:-{1,2}[\w-]+(?:=\S+)?\s+)*)([@A-Za-z0-9][\w@./=~^<>-]*)")


def is_official_package(name: str) -> bool:
    return normalise(name) in OFFICIAL_SET


def normalise(spec: str) -> str:
    spec = spec.strip("\"'`,;)")
    spec = re.split(r"==|>=|<=|~=|\[", spec)[0]
    if spec.startswith("@"):
        head, _, rest = spec[1:].partition("@")
        spec = "@" + head
    else:
        spec = spec.split("@", 1)[0]
    return spec.lower()


def levenshtein(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > limit:
            return limit + 1
        prev = cur
    return prev[-1]


def lookalike(name: str) -> Optional[Tuple[str, int, str]]:
    """Return (official_name, distance, kind) if `name` imitates a bundled package."""
    n = name.lower()
    if n in OFFICIAL_SET or n in KNOWN_OK:
        return None
    best: Optional[Tuple[str, int, str]] = None
    for off in OFFICIAL:
        if len(off) < 8:
            continue
        limit = 2 if len(off) >= 16 else 1
        d = levenshtein(n, off, limit)
        if 1 <= d <= limit and (best is None or d < best[1]):
            best = (off, d, "edit")
    if best:
        return best
    base = n.split("/")[-1]
    for off in OFFICIAL:
        ob = off.split("/")[-1]
        if len(ob) >= 12 and base == ob and n != off:
            return (off, 0, "scope")
    return None


def candidates(text: str) -> List[str]:
    out = []
    for m in CMD_RX.finditer(text):
        pkg = m.group(2)
        if pkg.startswith((".", "/")) or "://" in pkg or pkg.endswith((".py", ".js", ".txt", ".json", ".toml")):
            continue
        out.append(normalise(pkg))
    return out


def check(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    seen = set()
    for ln, text in ctx.units:
        for name in candidates(text):
            hit = lookalike(name)
            if not hit or (ln, name) in seen:
                continue
            seen.add((ln, name))
            off, dist, kind = hit
            if kind == "edit":
                detail = "'%s' is %d character(s) away from '%s'" % (name, dist, off)
                sev = "high" if dist == 1 else "medium"
            else:
                detail = "'%s' reuses the name of '%s' under a different publisher" % (name, off)
                sev = "medium"
            out.append(make(ctx, "SV-TYP-001", ln, detail, sev, snippet=text))
    return out
