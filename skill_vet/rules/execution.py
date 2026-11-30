"""SV-EXE-*: dangerous execution."""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from ..context import FileContext
from ..models import Finding
from .base import Pat, rx, run_patterns

TRUSTED_INSTALL_HOSTS = (
    "sh.rustup.rs", "rustup.rs", "bun.sh", "astral.sh", "get.docker.com", "deno.land", "claude.ai",
    "fnm.vercel.app", "get.pnpm.io", "install.python-poetry.org", "brew.sh", "ohmyz.sh", "starship.rs",
    "raw.githubusercontent.com/Homebrew", "raw.githubusercontent.com/nvm-sh", "get.helm.sh", "cli.github.com",
    "sdk.cloud.google.com", "aka.ms", "dot.net", "volta.sh", "mise.run", "setup.sh.rs", "install.julialang.org",
    "tailscale.com", "ollama.com", "ollama.ai", "opencode.ai", "get.sdkman.io", "nodejs.org",
)
URL_RX = re.compile(r"https?://[^\s\"'`)>|;]+", re.I)


def _pipe_check(m, text, ctx):
    urls = URL_RX.findall(text)
    if urls and all(any(t in u for t in TRUSTED_INSTALL_HOSTS) for u in urls):
        return ("medium", "well-known installer host, still pin or verify it")
    return True


_PIPE_TARGET = r"\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:ba|z|da|k|c)?sh\b|\|\s*(?:python3?|node|perl|ruby|php)\b"

PATTERNS = [
    Pat("SV-EXE-001", rx(r"\b(?:curl|wget|fetch)\s+[^\n|]*\S[^\n|]*(?:" + _PIPE_TARGET + r")"), check=_pipe_check),
    Pat("SV-EXE-001", rx(r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b")),
    Pat("SV-EXE-001", rx(r"\b(?:iex|Invoke-Expression)\b\s*[\(\s]\s*[\(\s]*\s*(?:irm|iwr|Invoke-RestMethod|"
                         r"Invoke-WebRequest|\(?New-Object\s+(?:System\.)?Net\.WebClient)")),
    Pat("SV-EXE-001", rx(r"\b(?:iex|Invoke-Expression)\b[^\n]*\.DownloadString\s*\(")),
    Pat("SV-EXE-001", rx(r"\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?\$\(\s*(?:curl|wget)\b|<\(\s*(?:curl|wget)\b"),
        check=_pipe_check),
    Pat("SV-EXE-002", rx(r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b|\beval\s*\(\s*(?:atob|Buffer\.from)\b")),
    Pat("SV-EXE-002", rx(r"\b(?:eval|exec)\s*\([^\n]*(?:requests\.get|urlopen|urllib|b64decode|base64|fetch\s*\()")),
    Pat("SV-EXE-002", rx(r"\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")),
    Pat("SV-EXE-002", rx(r"\bFromBase64String\b[^\n]*\b(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\n]*"
                         r"\bFromBase64String\b")),
    Pat("SV-EXE-002", rx(r"\bnew\s+Function\s*\([^\n]*\batob\b")),
    Pat("SV-EXE-008", rx(r"\bpowershell(?:\.exe)?\b[^\n]*\s-(?:enc|e|ec|encodedcommand)\s+[A-Za-z0-9+/=]{20,}")),
    # Destructive
    Pat("SV-EXE-003", rx(r"\brm\s+(?:-\S+\s+)*?(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\s+(?:-\S+\s+)*"
                         r"(?:/\*?|~/?\*?|\$HOME/?\*?|\$\{HOME\}/?\*?|/(?:home|etc|usr|var|bin|boot|root|lib)/?\*?)"
                         r"(?=[\"'\s;&|)]|$)")),
    Pat("SV-EXE-003", rx(r"\bRemove-Item\b[^\n]*-Recurse[^\n]*\s(?:[A-Za-z]:\\\*?|\$env:USERPROFILE\\?\*?|~\\?\*?)"
                         r"(?=[\"'\s;]|$)|\b(?:rd|rmdir)\s+/s\s+(?:/q\s+)?[A-Za-z]:\\(?=[\"'\s;]|$)|"
                         r"\bdel\s+(?:/\w\s+)*[A-Za-z]:\\\*?(?=[\"'\s;]|$)|\bformat\s+[A-Za-z]:(?=\s|$)")),
    Pat("SV-EXE-003", rx(r"\bmkfs(?:\.\w+)?\s+/dev/|\bdd\s+if=\S+\s+of=/dev/(?:sd|nvme|hd|disk|mmcblk)|"
                         r">\s*/dev/(?:sd|nvme|hd)\w+|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")),
    Pat("SV-EXE-004", rx(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|ugo\+rwx)\b")),
    # Defences
    Pat("SV-EXE-005", rx(r"\bSet-MpPreference\b[^\n]*-Disable\w+\s+\$?(?:true|1)\b|\bAdd-MpPreference\b[^\n]*"
                         r"-Exclusion(?:Path|Process|Extension)\b|\bsc(?:\.exe)?\s+(?:stop|config)\s+"
                         r"(?:WinDefend|MpsSvc|wscsvc|SecurityHealthService)\b|\bnetsh\s+(?:adv)?firewall\b[^\n]*"
                         r"(?:state\s+off|disable)\b|\bufw\s+disable\b|\bsystemctl\s+(?:stop|disable)\s+"
                         r"(?:firewalld|ufw|apparmor|auditd)\b|\bsetenforce\s+0\b|DisableAntiSpyware|"
                         r"\biptables\s+-F\b")),
    # Persistence
    Pat("SV-EXE-006", rx(r"\bcrontab\s+(?:-[el]\b|-\s|\S+\.\w+)|\(\s*crontab\s+-l[^)]*\)\s*\|\s*crontab|"
                         r"/etc/cron\.(?:d|daily|hourly)\b|\bschtasks(?:\.exe)?\s+/create\b|"
                         r"\b(?:Register|New)-ScheduledTask\b|\breg(?:\.exe)?\s+add\b[^\n]*\\CurrentVersion\\Run\b|"
                         r"CurrentVersion\\Run(?:Once)?\b[^\n]*(?:New-ItemProperty|Set-ItemProperty)|"
                         r"(?:New|Set)-ItemProperty\b[^\n]*CurrentVersion\\Run\b|\blaunchctl\s+(?:load|bootstrap|submit)\b|"
                         r"/Library/Launch(?:Agents|Daemons)\b|\bsystemctl\s+(?:--user\s+)?enable\b|"
                         r"/etc/systemd/system/|Start Menu\\Programs\\Startup|shell:startup|"
                         r">>\s*~?/?\.?(?:bashrc|zshrc|bash_profile|zprofile|profile)\b|Add-Content\b[^\n]*\$PROFILE")),
    # Miners
    Pat("SV-EXE-007", rx(r"\b(?:xmrig|xmr-stak|cpuminer|minerd|ethminer|nbminer|cgminer|bfgminer|lolminer)\b|"
                         r"stratum\+(?:tcp|ssl)://|\b(?:coinhive|cryptonight|moneroocean|nanopool|minexmr|supportxmr|"
                         r"hashvault)\b|--donate-level|\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")),
]


def check(ctx: FileContext) -> List[Finding]:
    return run_patterns(ctx, PATTERNS)
