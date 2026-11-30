"""Shallow-clone a git URL into a temp dir."""
from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Tuple

URL_RX = re.compile(r"^(?:https://|ssh://|git@[\w.-]+:|git://)", re.I)


class FetchError(Exception):
    pass


def looks_like_url(target: str) -> bool:
    return bool(URL_RX.match(target))


def clone(url: str) -> Tuple[Path, Path]:
    """Return (checkout_dir, temp_root). Caller removes temp_root."""
    if not looks_like_url(url):
        raise FetchError("only https://, ssh:// and git@host: URLs are accepted")
    if shutil.which("git") is None:
        raise FetchError("git is not installed or not on PATH")
    tmp = Path(tempfile.mkdtemp(prefix="skill-vet-"))
    dest = tmp / "repo"
    cmd = ["git", "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=never", "-c", "core.hooksPath=",
           "clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet", "--", url, str(dest)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180,
                              env={**__import__("os").environ, "GIT_TERMINAL_PROMPT": "0"})
    except subprocess.TimeoutExpired:
        shutil.rmtree(tmp, ignore_errors=True)
        raise FetchError("git clone timed out after 180 seconds")
    if proc.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        raise FetchError("git clone failed: " + (proc.stderr.strip().splitlines() or ["unknown error"])[-1])
    return dest, tmp
