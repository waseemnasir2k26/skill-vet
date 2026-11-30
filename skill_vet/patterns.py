"""Shared regexes. Kept in one place so output redaction and the secrets rule agree."""
from __future__ import annotations

import re

SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI API key", re.compile(r"\b(?:sk-proj-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{48})\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
]

# The documented AWS example key is not a leak.
SECRET_ALLOW = ("AKIAIOSFODNN7EXAMPLE",)


def redact(text: str) -> str:
    """Replace anything that looks like a secret with first-4-chars + [REDACTED]."""
    for _name, rx in SECRET_PATTERNS:
        text = rx.sub(lambda m: m.group(0)[:4] + "[REDACTED]", text)
    return text
