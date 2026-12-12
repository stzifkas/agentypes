"""agentypes: make unsafe LLM-agent code a type error.

Principle: plain ``str`` is untrusted. Trust is a type you have to earn.
"""

from importlib.metadata import PackageNotFoundError, version

from .approval import (
    Action,
    ApprovalError,
    ApprovalExpired,
    ApprovalInvalid,
    ApprovalReused,
    ApprovalStore,
    Approved,
    MemoryApprovalStore,
    grant,
    unseal,
)
from .effects import (
    ADDITIVE,
    DESTRUCTIVE,
    READ_ONLY,
    UNKNOWN,
    Effects,
    Exposure,
    PolicyError,
    ToolSpec,
    Violation,
    check_toolset,
    find_violations,
    spec_of,
    tool_spec,
)
from .prompt import Fenced, Prompt, fence
from .sinks import sanitizer
from .trust import Source, Untrusted, allow

try:
    __version__ = version("agentypes")
except PackageNotFoundError:  # pragma: no cover - running from a source tree
    __version__ = "0.0.0+unknown"

__all__ = [
    "ADDITIVE",
    "DESTRUCTIVE",
    "READ_ONLY",
    "UNKNOWN",
    "Action",
    "ApprovalError",
    "ApprovalExpired",
    "ApprovalInvalid",
    "ApprovalReused",
    "ApprovalStore",
    "Approved",
    "Effects",
    "Exposure",
    "Fenced",
    "MemoryApprovalStore",
    "PolicyError",
    "Prompt",
    "Source",
    "ToolSpec",
    "Untrusted",
    "Violation",
    "allow",
    "check_toolset",
    "fence",
    "find_violations",
    "grant",
    "sanitizer",
    "spec_of",
    "tool_spec",
    "unseal",
]
