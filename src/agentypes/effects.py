"""What a tool can do, declared once, enforced when the toolset is built.

``Effects`` mirrors MCP's tool annotations field for field, with MCP's
worst-case defaults (an unannotated tool is assumed to be writable,
destructive, non-idempotent and open-world). ``Exposure`` labels the three
legs of the "lethal trifecta": private data, untrusted input, external
communication. An agent holding all three can be steered by injected text
into sending your data out, so ``check_toolset`` refuses that combination.
"""

from __future__ import annotations

import typing
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import Flag, auto
from typing import Any, TypeVar

__all__ = [
    "ADDITIVE",
    "DESTRUCTIVE",
    "READ_ONLY",
    "TRIFECTA",
    "UNKNOWN",
    "Effects",
    "Exposure",
    "PolicyError",
    "ToolSpec",
    "Violation",
    "check_toolset",
    "find_violations",
    "spec_of",
    "tool_spec",
]


@dataclass(frozen=True)
class Effects:
    read_only: bool = False
    destructive: bool = True
    idempotent: bool = False
    open_world: bool = True


READ_ONLY = Effects(read_only=True, destructive=False, idempotent=True, open_world=False)
ADDITIVE = Effects(read_only=False, destructive=False, idempotent=False, open_world=False)
DESTRUCTIVE = Effects(read_only=False, destructive=True, idempotent=False, open_world=False)
UNKNOWN = Effects()


class Exposure(Flag):
    NONE = 0
    PRIVATE_DATA = auto()
    UNTRUSTED_INPUT = auto()
    EXTERNAL_COMMS = auto()


TRIFECTA = Exposure.PRIVATE_DATA | Exposure.UNTRUSTED_INPUT | Exposure.EXTERNAL_COMMS


@dataclass(frozen=True)
class ToolSpec:
    effects: Effects
    exposure: Exposure
    requires_approval: bool
    waive_reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "read_only": self.effects.read_only,
            "destructive": self.effects.destructive,
            "idempotent": self.effects.idempotent,
            "open_world": self.effects.open_world,
            "exposure": [e.name for e in Exposure if e and e in self.exposure],
            "requires_approval": self.requires_approval,
        }


# Unlabeled tools: worst-case effects (so approval stays on), unknown exposure.
# They are reported as AP001 unless allow_unlabeled=True; they do not count toward AP003.
UNLABELED = ToolSpec(UNKNOWN, Exposure.NONE, requires_approval=True)

F = TypeVar("F", bound=Callable[..., Any])


def tool_spec(
    *,
    effects: Effects,
    exposure: Exposure = Exposure.NONE,
    requires_approval: bool | None = None,
    waive_reason: str | None = None,
) -> Callable[[F], F]:
    """Declare a tool's effects once. Approval defaults to on for anything
    that writes destructively; turning it off for such a tool needs a
    ``waive_reason``. A return type of ``Fenced`` adds UNTRUSTED_INPUT."""

    def deco(fn: F) -> F:
        exp = exposure
        if _returns_fenced(fn):
            exp |= Exposure.UNTRUSTED_INPUT
        approval = (
            requires_approval if requires_approval is not None else (effects.destructive and not effects.read_only)
        )
        setattr(fn, "__agentypes_spec__", ToolSpec(effects, exp, approval, waive_reason))  # noqa: B010
        return fn

    return deco


def spec_of(fn: Callable[..., Any]) -> ToolSpec | None:
    spec = getattr(fn, "__agentypes_spec__", None)
    return spec if isinstance(spec, ToolSpec) else None


@dataclass(frozen=True)
class Violation:
    code: str  # AP001..AP003, see agentypes.rules.RULES
    tools: tuple[str, ...]
    message: str

    def __str__(self) -> str:
        return f"{self.code} {self.message}"


class PolicyError(Exception):
    """Raised by check_toolset (and every adapter) with all violations found."""

    def __init__(self, violations: list[Violation]) -> None:
        self.violations = violations
        super().__init__("\n".join(str(v) for v in violations))


def find_violations(tools: Iterable[Callable[..., Any]], *, allow_unlabeled: bool = False) -> list[Violation]:
    """Return toolset policy violations without raising."""
    found: list[Violation] = []
    combined = Exposure.NONE
    legs = (Exposure.PRIVATE_DATA, Exposure.UNTRUSTED_INPUT, Exposure.EXTERNAL_COMMS)
    holders: dict[Exposure, list[str]] = {leg: [] for leg in legs}
    for fn in tools:
        name = getattr(fn, "__name__", repr(fn))
        spec = spec_of(fn)
        if spec is None:
            if not allow_unlabeled:
                found.append(
                    Violation(
                        "AP001",
                        (name,),
                        f"{name}: no @tool_spec; declare effects and exposure (allow_unlabeled=True while migrating)",
                    )
                )
            spec = UNLABELED
        combined |= spec.exposure
        for leg in legs:
            if leg in spec.exposure:
                holders[leg].append(name)
        e = spec.effects
        if e.destructive and not e.read_only and not spec.requires_approval and not spec.waive_reason:
            found.append(
                Violation(
                    "AP002", (name,), f"{name}: destructive without approval (turn it on, or pass waive_reason=...)"
                )
            )
    if TRIFECTA in combined:
        detail = "; ".join(f"{leg.name}: {', '.join(holders[leg])}" for leg in legs)
        involved = tuple(dict.fromkeys(n for leg in legs for n in holders[leg]))
        found.append(
            Violation("AP003", involved, f"lethal trifecta in one agent ({detail}). Split the agent or drop a leg.")
        )
    return found


def check_toolset(tools: Iterable[Callable[..., Any]], *, allow_unlabeled: bool = False) -> None:
    """Raise PolicyError if the toolset is unsafe. Call when the agent is built,
    so a bad combination fails at startup and in tests, not in production."""
    found = find_violations(tools, allow_unlabeled=allow_unlabeled)
    if found:
        raise PolicyError(found)


def _returns_fenced(fn: Callable[..., Any]) -> bool:
    from .prompt import Fenced

    try:
        hints = typing.get_type_hints(fn, include_extras=True)
    except Exception:
        return False

    def contains(tp: object) -> bool:
        if tp is Fenced:
            return True
        return any(contains(arg) for arg in typing.get_args(tp))

    return contains(hints.get("return"))
