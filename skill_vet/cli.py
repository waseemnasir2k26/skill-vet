"""Command line interface. Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage error."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .gitfetch import FetchError, clone, looks_like_url
from .ignore import IgnoreRules
from .report import jsonout, pretty, sarif
from .rules.catalog import RULES
from .scanner import scan

LEVELS = ["critical", "high", "medium", "low", "none"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skill-vet", description="Security scanner for AI agent skills and MCP configs.")
    p.add_argument("--version", action="version", version="skill-vet " + __version__)
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="scan a folder, file or git URL")
    s.add_argument("target", help="path to a skill/plugin/config folder or file, or a git URL")
    s.add_argument("--fail-on", choices=LEVELS, default="high", help="exit 1 at or above this severity (default: high)")
    fmt = s.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="JSON output")
    fmt.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 output (GitHub code scanning)")
    s.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    s.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    s.add_argument("--strict", action="store_true", help="never lower severity for warning-style lines")
    s.add_argument("--no-ignore", action="store_true", help="ignore .skillvetignore and inline ignore comments")
    s.add_argument("--trust-ignores", action="store_true",
                   help="honor allowlists found inside a cloned git URL (off by default: the repo is untrusted)")
    s.add_argument("--ignore-file", help="extra allowlist file kept outside the scanned folder")
    sub.add_parser("rules", help="list every rule")
    return p


def _cmd_rules() -> int:
    print("%-11s %-9s %-20s %s" % ("ID", "SEVERITY", "FAMILY", "DESCRIPTION"))
    for rid, r in sorted(RULES.items()):
        print("%-11s %-9s %-20s %s" % (rid, r.severity, r.family, r.title))
    return 0


def _base_uri(root: Path) -> str:
    """Repo-relative prefix so SARIF locations resolve when the scanned folder is a subfolder of the cwd."""
    d = root if root.is_dir() else root.parent
    try:
        rel = os.path.relpath(d.resolve(), Path.cwd().resolve())
    except ValueError:
        return ""
    if rel == "." or rel.startswith(".."):
        return ""
    return rel.replace(os.sep, "/")


def _cmd_scan(a: argparse.Namespace) -> int:
    tmp_root: Optional[Path] = None
    is_url = looks_like_url(a.target)
    try:
        if is_url:
            try:
                root, tmp_root = clone(a.target)
            except FetchError as e:
                print("skill-vet: " + str(e), file=sys.stderr)
                return 2
        else:
            root = Path(os.path.expanduser(a.target))
            if not root.exists():
                print("skill-vet: path not found: %s" % a.target, file=sys.stderr)
                return 2
        extra = IgnoreRules.from_file(Path(a.ignore_file)) if a.ignore_file else None
        honor = not a.no_ignore and (not is_url or a.trust_ignores)
        result = scan(root, strict=a.strict, honor_ignores=honor, extra_ignore=extra,
                      target_label=a.target)
    finally:
        if tmp_root is not None:
            shutil.rmtree(tmp_root, ignore_errors=True)

    if a.json:
        text = jsonout.render(result)
    elif a.sarif:
        text = sarif.render(result, base_uri="" if is_url else _base_uri(root))
    else:
        color = (not a.no_color and not a.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ)
        text = pretty.render(result, color=color)
    if a.output:
        Path(a.output).write_text(text + "\n", encoding="utf-8")
        if not (a.json or a.sarif):
            pass
    else:
        print(text)
    return 1 if result.exceeds(a.fail_on) else 0


def main(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass
    parser = build_parser()
    try:
        a = parser.parse_args(argv)
    except SystemExit as e:
        return int(e.code) if isinstance(e.code, int) else 2
    if a.cmd == "scan":
        return _cmd_scan(a)
    if a.cmd == "rules":
        return _cmd_rules()
    parser.print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
