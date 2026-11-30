from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITY_ORDER = ("low", "medium", "high", "critical")


def sev_rank(sev: str) -> int:
    return SEVERITY_ORDER.index(sev)


def downgrade(sev: str) -> str:
    return SEVERITY_ORDER[max(0, sev_rank(sev) - 1)]


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    path: str
    line: int
    snippet: str
    remediation: str
    family: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
