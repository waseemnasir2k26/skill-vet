"""FileContext: one scanned file plus lazily computed views (lines, json, frontmatter, units)."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .frontmatter import parse_frontmatter, split_frontmatter
from .models import downgrade
from .patterns import redact

MD_EXT = {".md", ".mdx", ".markdown", ".txt", ".rst"}
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs",
              ".ts", ".rb", ".pl", ".php"}
YAML_EXT = {".yml", ".yaml"}
OTHER_EXT = {".toml", ".cfg", ".ini", ".conf", ".env", ".properties"}

DEFENSIVE = re.compile(
    r"\b(never|do not|don't|dont|must not|should not|avoid|forbid(?:den)?|blocks?|blocked|deny|denied|"
    r"refuse|reject|warning|dangerous|unsafe|malicious|attacks?|attacker|injection|detect|suspicious|"
    r"untrusted|anti-?pattern|red flag|scan for|look for|grep for|example of|rather than|instead of|guard|prevents?|"
    r"protects?)\b",
    re.I,
)
SKIP_JSON_KEYS = {"deny", "ask"}


class FileContext:
    def __init__(self, rel: str, text: str, name: str, strict: bool = False) -> None:
        self.rel = rel
        self.text = text
        self.name = name.lower()
        self.strict = strict
        dot = self.name.rfind(".")
        self.ext = self.name[dot:] if dot > 0 else ""
        if self.name.startswith(".env"):
            self.kind = "env"
        elif self.ext == ".json":
            self.kind = "json"
        elif self.ext in MD_EXT:
            self.kind = "md"
        elif self.ext in SCRIPT_EXT or text.startswith("#!"):
            self.kind = "script"
        elif self.ext in YAML_EXT:
            self.kind = "yaml"
        else:
            self.kind = "other"
        self.lines: List[str] = text.split("\n")
        self._json: Any = None
        self._json_tried = False
        self._fm: Optional[Tuple[Dict[str, Any], int, int]] = None
        self._fm_tried = False
        self._units: Optional[List[Tuple[int, str]]] = None
        self._cursor = 0

    # -- json -----------------------------------------------------------
    @property
    def json(self) -> Any:
        if not self._json_tried:
            self._json_tried = True
            if self.kind == "json":
                try:
                    self._json = json.loads(self.text.lstrip("﻿"))
                except Exception:
                    self._json = None
        return self._json

    def locate(self, needle: str, start: int = 0) -> int:
        """1-based line of the first line (from `start`) containing needle, else 1."""
        for i in range(start, len(self.lines)):
            if needle in self.lines[i]:
                return i + 1
        if start:
            return self.locate(needle, 0)
        return 1

    def locate_value(self, value: str) -> int:
        """Locate a JSON string value, walking forward so duplicates map to later lines."""
        needle = json.dumps(value, ensure_ascii=False)[1:-1]
        for start in (self._cursor, 0):
            for i in range(start, len(self.lines)):
                if needle in self.lines[i]:
                    self._cursor = i
                    return i + 1
        return 1

    # -- frontmatter ----------------------------------------------------
    @property
    def frontmatter(self) -> Optional[Tuple[Dict[str, Any], int, int]]:
        if not self._fm_tried:
            self._fm_tried = True
            if self.kind in ("md", "yaml"):
                sp = split_frontmatter(self.text)
                if sp:
                    raw, first, last = sp
                    self._fm = (parse_frontmatter(raw), first, last)
        return self._fm

    # -- units ----------------------------------------------------------
    @property
    def units(self) -> List[Tuple[int, str]]:
        """(line, text) pairs that line-based rules run over."""
        if self._units is None:
            data = self.json
            if data is None:
                self._units = [(i + 1, ln) for i, ln in enumerate(self.lines)]
            else:
                self._cursor = 0
                units: List[Tuple[int, str]] = []
                self._walk_json(data, units)
                units.extend(self._mcp_joined(data))
                self._units = units
        return self._units

    def _walk_json(self, node: Any, out: List[Tuple[int, str]]) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in SKIP_JSON_KEYS:
                    continue
                self._walk_json(v, out)
        elif isinstance(node, list):
            for v in node:
                self._walk_json(v, out)
        elif isinstance(node, str) and node:
            out.append((self.locate_value(node), node))

    def _mcp_joined(self, data: Any) -> List[Tuple[int, str]]:
        from .mcp import iter_servers  # local import avoids a cycle

        out = []
        for name, cfg in iter_servers(data):
            cmd = cfg.get("command")
            if isinstance(cmd, str):
                args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int))] if isinstance(
                    cfg.get("args"), list) else []
                out.append((self.locate(json.dumps(name)), " ".join([cmd] + args)))
        return out

    # -- helpers --------------------------------------------------------
    def adjust(self, line_no: int, sev: str) -> Tuple[str, Optional[str]]:
        """Downgrade one level when a markdown line is clearly a warning, not an instruction."""
        if self.strict or sev == "critical" or self.kind not in ("md", "script"):
            return sev, None
        if 1 <= line_no <= len(self.lines):
            line = self.lines[line_no - 1]
            if self.kind == "script" and not line.lstrip().startswith(("#", "//", "*", "/*", "<!--", "'")):
                return sev, None
        else:
            return sev, None
        if DEFENSIVE.search(line):
            return downgrade(sev), "lowered: line reads as a warning or example"
        return sev, None

    def snippet(self, line_no: int, text: Optional[str] = None) -> str:
        t = text if text is not None else (self.lines[line_no - 1] if 1 <= line_no <= len(self.lines) else "")
        t = redact(t.strip())
        return t if len(t) <= 160 else t[:157] + "..."
