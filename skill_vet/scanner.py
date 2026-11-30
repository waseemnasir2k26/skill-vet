"""File discovery and rule dispatch."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from .context import MD_EXT, OTHER_EXT, SCRIPT_EXT, YAML_EXT, FileContext
from .ignore import IgnoreRules, inline_ignores
from .models import Finding, sev_rank
from .rules import CHECKS

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache"}
TEXT_EXT = MD_EXT | SCRIPT_EXT | YAML_EXT | OTHER_EXT | {".json"}
SPECIAL_NAMES = {"dockerfile", "makefile", ".mcp.json", "skill.md"}
MAX_BYTES = 2_000_000
IGNORE_FILE = ".skillvetignore"


@dataclass
class ScanResult:
    target: str
    findings: List[Finding] = field(default_factory=list)
    suppressed: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    notes: List[str] = field(default_factory=list)

    def counts(self) -> dict:
        c = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def worst(self) -> Optional[str]:
        return max((f.severity for f in self.findings), key=sev_rank, default=None)

    def exceeds(self, threshold: str) -> bool:
        if threshold == "none":
            return False
        return any(sev_rank(f.severity) >= sev_rank(threshold) for f in self.findings)


def _wanted(name: str, path: Path) -> bool:
    low = name.lower()
    if low == IGNORE_FILE:
        return False
    ext = os.path.splitext(low)[1]
    if ext in TEXT_EXT or low in SPECIAL_NAMES or low.startswith(".env"):
        return True
    if ext == "":
        try:
            with open(path, "rb") as fh:
                return fh.read(2) == b"#!"
        except OSError:
            return False
    return False


def discover(root: Path) -> List[Path]:
    if root.is_file():
        return [root]
    out: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink():
                continue
            if _wanted(fn, p):
                out.append(p)
    return out


def _decode(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-16"):
        try:
            if enc == "utf-16" and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                continue
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def scan(root: Path, strict: bool = False, honor_ignores: bool = True,
         extra_ignore: Optional[IgnoreRules] = None, target_label: Optional[str] = None) -> ScanResult:
    root = root.resolve()
    result = ScanResult(target=target_label or str(root))
    base = root if root.is_dir() else root.parent
    ignores = IgnoreRules()
    if honor_ignores and (base / IGNORE_FILE).is_file():
        ignores.merge(IgnoreRules.from_file(base / IGNORE_FILE))
    if extra_ignore:
        ignores.merge(extra_ignore)

    seen = set()
    for path in discover(root):
        try:
            if path.stat().st_size > MAX_BYTES:
                result.files_skipped += 1
                result.notes.append("skipped (over 2 MB): %s" % path.name)
                continue
            raw = path.read_bytes()
        except OSError:
            result.files_skipped += 1
            continue
        if b"\x00" in raw[:2048] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            result.files_skipped += 1
            continue
        rel = path.relative_to(base).as_posix() if root.is_dir() else path.name
        ctx = FileContext(rel, _decode(raw).replace("\r\n", "\n"), path.name, strict=strict)
        result.files_scanned += 1
        inl = inline_ignores(ctx.lines) if honor_ignores else {}
        for check in CHECKS:
            try:
                found = check(ctx)
            except Exception as exc:  # a rule bug must never hide the rest of the scan
                result.notes.append("rule error in %s (%s): %s" % (check.__module__.split(".")[-1], rel, exc))
                continue
            for f in found:
                key = (f.rule_id, f.path, f.line)
                if key in seen:
                    continue
                seen.add(key)
                ids = inl.get(f.line, set())
                if "*" in ids or f.rule_id in ids or ignores.matches(rel, f.rule_id):
                    result.suppressed.append(f)
                else:
                    result.findings.append(f)
    order = lambda f: (-sev_rank(f.severity), f.path, f.line, f.rule_id)  # noqa: E731
    result.findings.sort(key=order)
    result.suppressed.sort(key=order)
    return result
