from __future__ import annotations

from agentypes import ADDITIVE, DESTRUCTIVE, READ_ONLY, Exposure, Fenced, Untrusted, fence, tool_spec


@tool_spec(effects=READ_ONLY, exposure=Exposure.PRIVATE_DATA)
def lookup_order(order_id: str) -> str:
    """Look up an order by id."""
    return order_id


@tool_spec(effects=READ_ONLY)
def fetch_help_article(url: str) -> Fenced:
    """Fetch a public help-centre article."""
    return fence(Untrusted("<html/>", source="web"))


@tool_spec(effects=ADDITIVE, exposure=Exposure.EXTERNAL_COMMS)
def send_email(to: str, body: str) -> str:
    """Send an email."""
    return "sent"


@tool_spec(effects=DESTRUCTIVE, exposure=Exposure.PRIVATE_DATA)
def cancel_order(order_id: str) -> str:
    """Cancel an order."""
    return "cancelled"


def untagged(x: str) -> str:
    """No spec."""
    return x
