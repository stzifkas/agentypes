"""Single registry of every check agentypes performs, with standard mappings.

``AT`` codes come from the linter (static), ``AP`` codes from the toolset
policy (raised when an agent is built). OWASP IDs refer to the OWASP Top 10
for Agentic Applications 2026; CWE IDs to MITRE's CWE list.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

__all__ = ["DOCS_URL", "RULES", "Rule", "Severity"]

Severity = Literal["error", "warning", "note"]

DOCS_URL = "https://github.com/stzifkas/agentypes/blob/main/docs/rules.md"


@dataclass(frozen=True)
class Rule:
    code: str
    name: str
    severity: Severity
    summary: str
    owasp: tuple[str, ...] = ()
    cwe: tuple[int, ...] = ()
    security_severity: float | None = None  # GitHub code scanning scale, 0.0-10.0

    @property
    def help_uri(self) -> str:
        return f"{DOCS_URL}#{self.code.lower()}"

    @property
    def tags(self) -> list[str]:
        return ["security", *(f"OWASP-{o}" for o in self.owasp), *(f"CWE-{c}" for c in self.cwe)]


_ALL = [
    Rule("AT000", "parse-error", "error", "File could not be parsed, so it was not checked."),
    Rule(
        "AT001",
        "brand-outside-sanitizer",
        "error",
        "A brand value is created outside a @sanitizer function, bypassing validation.",
        owasp=("ASI02",),
        cwe=(20,),
        security_severity=7.0,
    ),
    Rule(
        "AT002",
        "self-approval",
        "error",
        "grant() is called inside a tool the model can call, so the model can approve itself.",
        owasp=("ASI03",),
        cwe=(863,),
        security_severity=9.0,
    ),
    Rule(
        "AT003",
        "dynamic-instructions",
        "error",
        "An instruction slot (instructions=, system_prompt=, system=, Prompt()) is built from "
        "runtime text instead of literals plus fenced data.",
        owasp=("ASI01",),
        cwe=(1427,),
        security_severity=8.0,
    ),
    Rule(
        "AT004",
        "unlabeled-tool",
        "warning",
        "A framework tool has no @tool_spec, so its effects and approval are undeclared.",
        owasp=("ASI02",),
        security_severity=5.0,
    ),
    Rule(
        "AT005",
        "brand-in-model",
        "error",
        "A brand is a pydantic model field; validating input (e.g. model output) would mint it.",
        owasp=("ASI02",),
        cwe=(20,),
        security_severity=7.0,
    ),
    Rule(
        "AT006",
        "unsafe-text-exit",
        "note",
        "Untrusted text leaves its wrapper via unsafe_text(); review the destination.",
        owasp=("ASI01",),
        cwe=(1427,),
        security_severity=3.0,
    ),
    Rule(
        "AP001",
        "unlabeled-tool-in-agent",
        "error",
        "A tool without @tool_spec was given to an agent; its effects and exposure are unknown.",
        owasp=("ASI02",),
    ),
    Rule(
        "AP002",
        "destructive-without-approval",
        "error",
        "A destructive tool has approval turned off without a waive_reason.",
        owasp=("ASI02",),
        cwe=(862,),
    ),
    Rule(
        "AP003",
        "lethal-trifecta",
        "error",
        "One agent holds private data, untrusted input and external communication together.",
        owasp=("ASI01", "ASI02"),
        cwe=(200,),
    ),
]

RULES: dict[str, Rule] = {r.code: r for r in _ALL}
