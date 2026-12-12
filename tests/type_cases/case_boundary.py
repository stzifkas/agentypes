"""The model boundary: SDK types as they really are, and the Any hole."""
import json
from typing import NewType

from openai.types.chat.chat_completion_message_function_tool_call import Function
from pydantic import BaseModel

from agentypes import tool_spec, READ_ONLY, Exposure, Fenced, fence, Untrusted
from agentypes.llm import parse_args

RecipientEmail = NewType("RecipientEmail", str)


def send_email(to: RecipientEmail, body: str) -> None:
    return None


class SendEmailArgs(BaseModel):
    to: str
    body: str


def handle_tool_call(fn: Function) -> None:
    loose = json.loads(fn.arguments)
    send_email(loose["to"], loose["body"])  # HOLE: Any from json.loads silences every checker
    args = parse_args(fn.arguments, SendEmailArgs)
    send_email(args.to, args.body)  # E


@tool_spec(effects=READ_ONLY, exposure=Exposure.PRIVATE_DATA)
def lookup_order(order_id: str) -> str:
    """Look up an order."""
    return order_id


@tool_spec(effects=READ_ONLY)
def fetch_help_article(url: str) -> Fenced:
    """Fetch a help-centre article."""
    return fence(Untrusted("<html>...</html>", source="web"))


def decorated_tools_keep_their_types() -> None:
    lookup_order(42)  # E
    text: str = fetch_help_article("https://help.example.com/refunds")
    del text
