from __future__ import annotations

from typing import Callable, List

from ..context import FileContext
from ..models import Finding
from . import exfil, execution, injection, permissions, secrets, typosquat
from .catalog import RULES

CHECKS: List[Callable[[FileContext], List[Finding]]] = [
    injection.check, exfil.check, execution.check, permissions.check, typosquat.check, secrets.check,
]

__all__ = ["CHECKS", "RULES"]
