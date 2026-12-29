"""Base types for the attack module framework.

A module is a Python file in attack/modules/ that defines a subclass of
`AttackModule`. The runner loads it, checks `applies()`, and calls
`check(target, session)`. A module must be non-destructive: it confirms or
denies exploitability with a minimal probe and never writes to the target.
"""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Result:
    """Outcome of one module check against one target."""
    module: str
    target: str
    confirmed: bool
    severity: str = "info"
    cve: Optional[str] = None
    evidence: str = ""
    error: Optional[str] = None
    positive_control: bool = False


class AttackModule:
    """Base class. Subclasses set name/cve/severity and implement check()."""

    name: str = "unnamed"
    cve: Optional[str] = None
    severity: str = "info"
    # product/tech strings the module applies to, matched case-insensitively
    # against the target's known tech (from httpx) or banner. Empty = applies
    # to any HTTP target.
    applies_to: tuple = ()
    # "http" | "tcp" | "any"
    kind: str = "http"

    def applies(self, target: str, context: dict) -> bool:
        if not self.applies_to:
            return True
        hay = " ".join([
            str(context.get("tech", "")),
            str(context.get("banner", "")),
            str(context.get("server", "")),
        ]).lower()
        return any(a.lower() in hay for a in self.applies_to)

    def check(self, target: str, session) -> Result:
        raise NotImplementedError
