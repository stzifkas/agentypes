"""Prompt: only literals plus fenced data may steer a model."""
from agentypes import Prompt, Untrusted


def run_privileged(system: Prompt, user_msg: str) -> None:
    return None


def handle(user_msg: str, ticket: Untrusted, instr: str) -> None:
    run_privileged(Prompt("You are a billing assistant."), user_msg)
    run_privileged(f"You are a billing assistant. Context: {user_msg}", user_msg)  # E
    run_privileged("You are a billing assistant.", user_msg)  # E
    run_privileged(Prompt(f"Context: {user_msg}"), user_msg)  # E[pyright,ty]
    run_privileged(Prompt.compose(instr, ticket=ticket), user_msg)  # E[pyright,ty]
    run_privileged(Prompt.compose("Summarise the ticket.", ticket=ticket, today="2026-12-11"), user_msg)
    joined = Prompt("A.") + Prompt("B.")
    run_privileged(joined, user_msg)  # E
    run_privileged(Prompt.concat(Prompt("A."), Prompt("B.")), user_msg)
