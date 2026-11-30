"""Frontmatter parsing. Uses PyYAML when installed, falls back to a small parser."""
from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

try:  # optional
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None


def split_frontmatter(text: str) -> Optional[Tuple[str, int, int]]:
    """Return (raw_frontmatter, first_line, last_line) or None. Lines are 1-based."""
    if not text.startswith("---"):
        return None
    lines = text.split("\n")
    if lines[0].strip() != "---":
        return None
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            return "\n".join(lines[1:i]), 2, i
    return None


def _split_top(s: str, sep: str) -> list:
    out, depth, cur = [], 0, []
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def _scalar(v: str) -> Any:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return [_scalar(x) for x in _split_top(v[1:-1], ",") if x.strip()]
    return v


def _fallback(raw: str) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    key: Optional[str] = None
    for line in raw.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", line)
        if m and not line.startswith((" ", "\t")):
            key, val = m.group(1), m.group(2)
            if val in ("|", ">", "|-", ">-", ""):
                data[key] = ""
            else:
                data[key] = _scalar(val)
        elif key is not None:
            s = line.strip()
            if s.startswith("- "):
                if not isinstance(data.get(key), list):
                    data[key] = []
                data[key].append(_scalar(s[2:]))
            else:
                cur = data.get(key)
                data[key] = (cur + " " + s).strip() if isinstance(cur, str) else cur
    return data


def parse_frontmatter(raw: str) -> Dict[str, Any]:
    if yaml is not None:
        try:
            data = yaml.safe_load(raw)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return _fallback(raw)


def split_tools(value: Any) -> list:
    """Normalise an allowed-tools value (string, comma/space separated, or list) to a list."""
    if value is None:
        return []
    if isinstance(value, list):
        out: list = []
        for v in value:
            out.extend(split_tools(v))
        return out
    s = str(value).strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    out = []
    for part in _split_top(s, ","):
        buf, depth = [], 0
        for ch in part:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            if ch.isspace() and depth == 0:
                if buf:
                    out.append("".join(buf))
                    buf = []
            else:
                buf.append(ch)
        if buf:
            out.append("".join(buf))
    return [t.strip("\"'") for t in out if t.strip("\"'")]
