"""LangChain v1: builds tools plus the HumanInTheLoopMiddleware whose
``interrupt_on`` map is derived from @tool_spec, so it cannot drift from the
tool list (the usual failure: a new destructive tool nobody added to the dict)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

try:
    from langchain.agents.middleware import HumanInTheLoopMiddleware
    from langchain_core.tools import BaseTool
    from langchain_core.tools import tool as lc_tool
except ImportError as e:  # pragma: no cover
    raise ImportError("agentypes.adapters.langchain needs: pip install 'agentypes[langchain]'") from e

from ..effects import UNLABELED, check_toolset, spec_of


def tools_with_gate(
    *fns: Callable[..., Any], allow_unlabeled: bool = False
) -> tuple[list[BaseTool], HumanInTheLoopMiddleware]:
    check_toolset(fns, allow_unlabeled=allow_unlabeled)
    built: list[BaseTool] = []
    interrupt_on: dict[str, Any] = {}
    for fn in fns:
        spec = spec_of(fn) or UNLABELED
        t = lc_tool(fn)
        t.metadata = {**(t.metadata or {}), "agentypes": spec.as_dict()}
        built.append(t)
        interrupt_on[t.name] = spec.requires_approval
    return built, HumanInTheLoopMiddleware(interrupt_on=interrupt_on)
