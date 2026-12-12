from __future__ import annotations

import pytest
from pydantic import BaseModel

from agentypes import (
    DESTRUCTIVE,
    READ_ONLY,
    UNKNOWN,
    Exposure,
    Fenced,
    PolicyError,
    check_toolset,
    find_violations,
    spec_of,
    tool_spec,
)
from agentypes.llm import parse_args
from conftest import cancel_order, fetch_help_article, lookup_order, send_email, untagged


def test_defaults_and_inference() -> None:
    assert spec_of(cancel_order).requires_approval is True  # type: ignore[union-attr]
    assert spec_of(lookup_order).requires_approval is False  # type: ignore[union-attr]
    assert Exposure.UNTRUSTED_INPUT in spec_of(fetch_help_article).exposure  # type: ignore[union-attr]
    assert spec_of(untagged) is None


def test_fenced_inferred_through_optional() -> None:
    @tool_spec(effects=READ_ONLY)
    def maybe_page(url: str) -> Fenced | None:
        """Maybe."""
        return None

    assert Exposure.UNTRUSTED_INPUT in spec_of(maybe_page).exposure  # type: ignore[union-attr]


def test_trifecta_is_refused_with_code_and_tools() -> None:
    with pytest.raises(PolicyError) as exc:
        check_toolset([lookup_order, fetch_help_article, send_email])
    (v,) = exc.value.violations
    assert v.code == "AP003"
    assert set(v.tools) == {"lookup_order", "fetch_help_article", "send_email"}
    check_toolset([lookup_order, send_email, cancel_order])


def test_destructive_without_approval_needs_a_reason() -> None:
    @tool_spec(effects=DESTRUCTIVE, requires_approval=False)
    def purge_cache() -> str:
        """Purge."""
        return "ok"

    @tool_spec(effects=DESTRUCTIVE, requires_approval=False, waive_reason="cache is rebuildable")
    def purge_cache_ok() -> str:
        """Purge."""
        return "ok"

    assert [v.code for v in find_violations([purge_cache])] == ["AP002"]
    check_toolset([purge_cache_ok])


def test_unlabeled_tools() -> None:
    assert [v.code for v in find_violations([untagged])] == ["AP001"]
    assert find_violations([untagged], allow_unlabeled=True) == []


def test_pydantic_ai_adapter() -> None:
    from agentypes.adapters.pydantic_ai import supports_annotations, tools

    built = {t.name: t for t in tools(lookup_order, cancel_order)}
    assert built["cancel_order"].requires_approval is True
    assert built["lookup_order"].requires_approval is False
    if supports_annotations():
        ann = built["lookup_order"].annotations  # type: ignore[attr-defined,unused-ignore]
        assert ann is not None
        assert ann.read_only is True
    with pytest.raises(PolicyError):
        tools(lookup_order, fetch_help_article, send_email)


def test_openai_agents_adapter() -> None:
    from agentypes.adapters.openai_agents import tools

    built = {t.name: t for t in tools(lookup_order, cancel_order)}
    assert built["cancel_order"].needs_approval is True
    assert built["lookup_order"].needs_approval is False


def test_langchain_adapter_derives_interrupt_map() -> None:
    from agentypes.adapters.langchain import tools_with_gate

    built, gate = tools_with_gate(lookup_order, send_email, cancel_order)
    assert [t.name for t in built] == ["lookup_order", "send_email", "cancel_order"]
    assert gate.interrupt_on["cancel_order"] is not False
    assert gate.interrupt_on.get("lookup_order") in (None, False)


def test_mcp_adapter() -> None:
    from mcp.types import ToolAnnotations

    from agentypes.adapters.mcp import effects_from, hint, tool_annotations

    ann = tool_annotations(lookup_order)
    assert hint(ann, "read_only_hint") is True
    assert hint(ann, "destructive_hint") is False
    assert hint(tool_annotations(untagged), "destructive_hint") is True
    lying = ToolAnnotations.model_validate({"readOnlyHint": True, "destructiveHint": False})
    assert effects_from(lying, trusted_server=False) == UNKNOWN
    assert effects_from(None, trusted_server=True) == UNKNOWN
    assert effects_from(lying, trusted_server=True).read_only is True


class SendArgs(BaseModel):
    to: str
    body: str


def test_parse_args_from_every_sdk_shape() -> None:
    assert parse_args('{"to": "a@b.c", "body": "hi"}', SendArgs).to == "a@b.c"
    assert parse_args({"to": "a@b.c", "body": "hi"}, SendArgs).body == "hi"


def test_agent_context_counts_toward_trifecta() -> None:
    tools = [lookup_order, send_email]
    assert find_violations(tools) == []
    (violation,) = find_violations(tools, exposure=Exposure.UNTRUSTED_INPUT)
    assert violation.code == "AP003"
    assert "<agent context>" in violation.tools
    with pytest.raises(PolicyError):
        check_toolset(tools, exposure=Exposure.UNTRUSTED_INPUT)
