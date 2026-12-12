"""Branded sinks and Untrusted text. Lines marked `# E` must be type errors."""
from typing import NewType

from agentypes import Untrusted, sanitizer

RecipientEmail = NewType("RecipientEmail", str)


def send_email(to: RecipientEmail, body: str) -> None:
    return None


@sanitizer
def known_recipient(addr: str, contacts: set[str]) -> RecipientEmail | None:
    return RecipientEmail(addr) if addr in contacts else None


def handle(llm_extracted_email: str, page: Untrusted, contacts: set[str]) -> None:
    send_email(llm_extracted_email, "hi")  # E
    rcpt = known_recipient(llm_extracted_email, contacts)
    send_email(rcpt, "hi")  # E
    if rcpt is not None:
        send_email(rcpt, "hi")
    log_line: str = page  # E
    summary = "Summary: " + page  # E
    send_email(page, "hi")  # E
    del log_line, summary
