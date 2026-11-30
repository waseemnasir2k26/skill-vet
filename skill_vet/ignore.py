"""Allowlisting: .skillvetignore and inline skill-vet-ignore comments."""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Dict, List, Set, Tuple

RULE_RX = re.compile(r"SV-[A-Z]{3}-\d{3}")
INLINE_RX = re.compile(r"skill-vet-ignore\b([^\n]*)")


class IgnoreRules:
    """Each line of .skillvetignore: `RULE_ID [glob]`, `all [glob]`, or just `glob`."""

    def __init__(self) -> None:
        self.entries: List[Tuple[str, str]] = []  # (rule or "*", glob or "*")

    @classmethod
    def from_file(cls, path: Path) -> "IgnoreRules":
        r = cls()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return r
        r.add_text(text)
        return r

    def add_text(self, text: str) -> None:
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if RULE_RX.fullmatch(parts[0]) or parts[0].lower() == "all":
                rule = "*" if parts[0].lower() == "all" else parts[0]
                self.entries.append((rule, parts[1] if len(parts) > 1 else "*"))
            else:
                self.entries.append(("*", parts[0]))

    def merge(self, other: "IgnoreRules") -> None:
        self.entries.extend(other.entries)

    def matches(self, rel: str, rule_id: str) -> bool:
        for rule, glob in self.entries:
            if rule not in ("*", rule_id):
                continue
            g = glob.replace("\\", "/")
            while g.startswith("./"):
                g = g[2:]
            if g == "*" or fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel.split("/")[-1], g):
                return True
            if g.endswith("/") and rel.startswith(g):
                return True
        return False


def inline_ignores(lines: List[str]) -> Dict[int, Set[str]]:
    """Map 1-based line -> rule ids ignored there. A directive covers its own line and the next."""
    out: Dict[int, Set[str]] = {}
    for i, line in enumerate(lines, 1):
        m = INLINE_RX.search(line)
        if not m:
            continue
        ids = set(RULE_RX.findall(m.group(1)))
        if not ids and re.search(r"\ball\b", m.group(1)):
            ids = {"*"}
        if not ids:
            continue
        for ln in (i, i + 1):
            out.setdefault(ln, set()).update(ids)
    return out
