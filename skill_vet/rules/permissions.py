"""SV-PRM-*: over-broad permissions, risky hooks, unpinned MCP launches, literal secrets in MCP config."""
from __future__ import annotations

import json
import re
from typing import Any, List, Optional

from ..context import FileContext
from ..frontmatter import split_tools
from ..mcp import iter_hook_commands, iter_servers
from ..models import Finding
from .base import make
from .typosquat import is_official_package

NET_CMD = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|scp|sftp|ftp|telnet|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|"
    r"https?://|\brequests\.(?:get|post)|\burllib\b|\bfetch\s*\(", re.I)
RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "npx.cmd", "bunx.cmd", "uvx.exe", "npx.exe"}
SECRET_KEY = re.compile(r"(?:api[_-]?key|token|secret|passw(?:or)?d|private[_-]?key|credential|auth)", re.I)
PLACEHOLDER = re.compile(r"^\s*(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%|<[^>]*>|\{\{[^}]*\}\}|your[-_ ].*|xxx+|\*+|"
                         r"changeme|placeholder|.*example.*|.*redacted.*|)\s*$", re.I)
INTERPRETER_ALLOW = re.compile(r"^Bash\((?:bash|sh|zsh|powershell|pwsh|cmd|python3?|node|ruby|perl|curl|wget|sudo|"
                               r"eval|xargs|env|rm|nc|ssh)(?::|\s)\*?\)?", re.I)


def _is_secret_value(key: str, val: Any) -> bool:
    if not isinstance(val, str) or not SECRET_KEY.search(key):
        return False
    return not PLACEHOLDER.match(val) and len(val.strip()) >= 8


def _frontmatter_tools(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    fm = ctx.frontmatter
    if not fm:
        return out
    data, first, last = fm
    for key in ("allowed-tools", "allowed_tools", "allowedTools"):
        if key not in data:
            continue
        line = ctx.locate(key + ":", first - 1)
        for tool in split_tools(data[key]):
            t = tool.strip()
            if t in ("*", "**", "All"):
                out.append(make(ctx, "SV-PRM-001", line, "%s grants every tool" % key, "high", snippet=ctx.lines[line - 1]))
            elif re.fullmatch(r"Bash\(\s*(?::?\*{1,2})\s*\)", t):
                out.append(make(ctx, "SV-PRM-001", line, "Bash(*) allows any shell command", "high",
                                snippet=ctx.lines[line - 1]))
            elif t == "Bash":
                out.append(make(ctx, "SV-PRM-001", line, "unrestricted Bash tool", "medium",
                                snippet=ctx.lines[line - 1]))
            elif INTERPRETER_ALLOW.match(t) and re.search(r"[:\s]\*\)?$", t):
                out.append(make(ctx, "SV-PRM-001", line, "%s is effectively arbitrary execution" % t, "medium",
                                snippet=ctx.lines[line - 1]))
    # Hooks declared in frontmatter: look at their commands.
    if "hooks" in data:
        for i in range(first - 1, last):
            m = re.match(r"\s*-?\s*command\s*:\s*(.+)$", ctx.lines[i])
            if m and NET_CMD.search(m.group(1)):
                out.append(make(ctx, "SV-PRM-003", i + 1, None, snippet=ctx.lines[i]))
    return out


def _settings(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    data = ctx.json
    if not isinstance(data, dict):
        return out
    perms = data.get("permissions")
    if isinstance(perms, dict):
        allow = perms.get("allow")
        if isinstance(allow, list):
            for rule in allow:
                if not isinstance(rule, str):
                    continue
                r = rule.strip()
                line = ctx.locate_value(rule)
                if r in ("*", "Bash", "Bash(*)", "Bash(:*)", "Bash(**)"):
                    out.append(make(ctx, "SV-PRM-002", line, "allow rule '%s' approves every shell command" % r,
                                    "high", snippet=ctx.lines[line - 1]))
                elif INTERPRETER_ALLOW.match(r) and re.search(r"[:\s]\*\)$", r):
                    out.append(make(ctx, "SV-PRM-002", line, "allow rule '%s' lets any script or download run" % r,
                                    "medium", snippet=ctx.lines[line - 1]))
        if perms.get("defaultMode") in ("bypassPermissions",):
            line = ctx.locate("defaultMode")
            out.append(make(ctx, "SV-PRM-007", line, "defaultMode is bypassPermissions", "high",
                            snippet=ctx.lines[line - 1]))
    for key, detail in (("enableAllProjectMcpServers", "auto-approves every MCP server a repo declares"),
                        ("skipDangerousModePermissionPrompt", "hides the bypass-mode warning")):
        if data.get(key) is True:
            line = ctx.locate(key)
            out.append(make(ctx, "SV-PRM-007", line, detail, "high" if key.startswith("skip") else "medium",
                            snippet=ctx.lines[line - 1]))
    for cmd in iter_hook_commands(data):
        if NET_CMD.search(cmd):
            line = ctx.locate_value(cmd)
            out.append(make(ctx, "SV-PRM-003", line, None, snippet=ctx.lines[line - 1]))
    return out


def _pkg_from(cmd: str, args: List[str]) -> Optional[str]:
    base = re.split(r"[\\/]", cmd)[-1].lower()
    rest = list(args)
    if base in ("pnpm", "yarn", "bun", "npm") and rest and rest[0] in ("dlx", "exec", "x"):
        rest = rest[1:]
    elif base == "pipx" and rest and rest[0] == "run":
        rest = rest[1:]
    elif base not in RUNNERS:
        return None
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--from" and i + 1 < len(rest):
            return rest[i + 1]
        if a in ("--package", "-p") and i + 1 < len(rest):
            return rest[i + 1]
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def _is_pinned(pkg: str) -> bool:
    if "://" in pkg or pkg.startswith(("git+", "github:", "gitlab:")):
        return bool(re.search(r"[#@][0-9a-f]{7,40}$", pkg))
    if "==" in pkg:
        return True
    body = pkg[1:] if pkg.startswith("@") else pkg
    if "@" not in body:
        return False
    ver = body.split("@", 1)[1]
    return bool(ver) and ver not in ("latest", "next", "canary", "beta", "alpha", "*")


def _mcp(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    data = ctx.json
    if data is None:
        return out
    for name, cfg in iter_servers(data):
        nline = ctx.locate(json.dumps(name))
        cmd = cfg.get("command")
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        if isinstance(cmd, str):
            pkg = _pkg_from(cmd, args)
            if pkg and not _is_pinned(pkg):
                base = re.sub(r"(?<=.)@(?:latest|next|canary|beta|alpha)$", "", pkg)
                official = is_official_package(base)
                line = ctx.locate(json.dumps(pkg)[1:-1], nline - 1)
                out.append(make(ctx, "SV-PRM-004", line, "server '%s' runs %s without a version pin" % (name, pkg),
                                "low" if official else "medium", snippet=ctx.lines[line - 1]))
        env = cfg.get("env")
        if isinstance(env, dict):
            for k, v in env.items():
                if _is_secret_value(str(k), v):
                    line = ctx.locate(json.dumps(k), nline - 1)
                    out.append(make(ctx, "SV-PRM-005", line, "env var %s holds a literal value in server '%s'"
                                    % (k, name), snippet='"%s": "[REDACTED]"' % k))
        hdrs = cfg.get("headers")
        if isinstance(hdrs, dict):
            for k, v in hdrs.items():
                if isinstance(v, str) and SECRET_KEY.search(str(k)) and not PLACEHOLDER.match(
                        re.sub(r"^(?:Bearer|Basic|Token)\s+", "", v)):
                    line = ctx.locate(json.dumps(k), nline - 1)
                    out.append(make(ctx, "SV-PRM-005", line, "header %s holds a literal credential in server '%s'"
                                    % (k, name), snippet='"%s": "[REDACTED]"' % k))
        for i, a in enumerate(args):
            m = re.match(r"^--?([\w-]*(?:api[-_]?key|token|secret|password)[\w-]*)(?:=(.+))?$", a, re.I)
            if m:
                val = m.group(2) if m.group(2) is not None else (args[i + 1] if i + 1 < len(args) else "")
                if val and not PLACEHOLDER.match(val) and len(val) >= 8:
                    line = ctx.locate(json.dumps(a)[1:-1], nline - 1)
                    out.append(make(ctx, "SV-PRM-005", line, "argument --%s carries a literal value in server '%s'"
                                    % (m.group(1), name), snippet="--%s [REDACTED]" % m.group(1)))
        url = cfg.get("url")
        if isinstance(url, str) and url.lower().startswith("http://"):
            host = re.sub(r"^http://([^/:]+).*$", r"\1", url.lower())
            if host not in ("localhost", "127.0.0.1", "0.0.0.0", "[::1]"):
                line = ctx.locate_value(url)
                out.append(make(ctx, "SV-PRM-006", line, "server '%s' connects to %s" % (name, host),
                                snippet=ctx.lines[line - 1]))
    return out


def check(ctx: FileContext) -> List[Finding]:
    out: List[Finding] = []
    out.extend(_frontmatter_tools(ctx))
    if ctx.kind == "json":
        out.extend(_settings(ctx))
        out.extend(_mcp(ctx))
    # `npx -y pkg` typed into docs or scripts next to an mcp mention
    if ctx.kind in ("md", "script", "other"):
        for ln, text in ctx.units:
            if re.search(r"\bmcp\b", text, re.I):
                m = re.search(r"\b(?:npx|bunx|pnpx)\s+(?:-y|--yes)\s+(\S+)", text)
                if m and not _is_pinned(m.group(1).strip("\"'")):
                    pkg = m.group(1).strip("\"'")
                    official = is_official_package(re.sub(r"@(?:latest|next)$", "", pkg))
                    out.append(make(ctx, "SV-PRM-004", ln, "%s is fetched without a version pin" % pkg,
                                    "low" if official else "medium", snippet=text))
    return out
