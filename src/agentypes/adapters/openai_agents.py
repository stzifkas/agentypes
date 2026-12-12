"""OpenAI Agents SDK: sets function_tool(needs_approval=...) from @tool_spec."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

try:
    from agents import FunctionTool, function_tool
except ImportError as e:  # pragma: no cover
    raise ImportError("agentypes.adapters.openai_agents needs: pip install 'agentypes[openai-agents]'") from e

from ..effects import UNLABELED, Exposure, check_toolset, spec_of


def tools(
    *fns: Callable[..., Any], allow_unlabeled: bool = False, exposure: Exposure = Exposure.NONE
) -> list[FunctionTool]:
    check_toolset(fns, allow_unlabeled=allow_unlabeled, exposure=exposure)
    return [function_tool(fn, needs_approval=(spec_of(fn) or UNLABELED).requires_approval) for fn in fns]
