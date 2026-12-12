"""Approval as a capability for actions your own code executes."""
from dataclasses import dataclass

from agentypes import Action, Approved, grant


@dataclass(frozen=True)
class DeleteAccount(Action):
    customer_id: str


@dataclass(frozen=True)
class IssueRefund(Action):
    order_id: str
    amount_cents: int


def delete_account(approved: Approved[DeleteAccount]) -> None:
    action = approved.use()
    print(action.customer_id)


def after_llm_decision(customer_id: str) -> None:
    delete_account()  # E
    delete_account(DeleteAccount(customer_id))  # E
    delete_account(grant(IssueRefund("o1", 500), approver="ops"))  # E
    delete_account(grant(DeleteAccount(customer_id), approver="sokratis"))
