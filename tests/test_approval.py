from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from datetime import timedelta

import pytest

from agentypes import (
    Action,
    ApprovalExpired,
    ApprovalInvalid,
    ApprovalReused,
    ApprovalStore,
    Approved,
    MemoryApprovalStore,
    grant,
    unseal,
)

KEY = b"k" * 32


@dataclass(frozen=True)
class DeleteAccount(Action):
    customer_id: str


@dataclass(frozen=True)
class IssueRefund(Action):
    order_id: str
    amount_cents: int


class Undecorated(Action):  # forgot @dataclass(frozen=True): fields would not be tracked
    x: int = 1


@dataclass(frozen=True)
class HasBytes(Action):
    blob: bytes


def test_use_returns_the_approved_action_once() -> None:
    a = grant(DeleteAccount("c1"), approver="sokratis")
    assert a.use().customer_id == "c1"
    with pytest.raises(ApprovalReused):
        a.use()


def test_cannot_construct_directly() -> None:
    with pytest.raises(PermissionError):
        Approved(DeleteAccount("c1"), "me", "n", 0.0, 1e12, object())


def test_expiry() -> None:
    a = grant(DeleteAccount("c1"), approver="sokratis", ttl=timedelta(seconds=5))
    with pytest.raises(ApprovalExpired):
        a.use(now=a.expires_at + 1)


def test_rejects_bad_grants() -> None:
    with pytest.raises(ValueError, match="approver"):
        grant(DeleteAccount("c1"), approver="")
    with pytest.raises(ValueError, match="ttl"):
        grant(DeleteAccount("c1"), approver="x", ttl=timedelta(0))
    with pytest.raises(TypeError, match="frozen"):
        grant(Undecorated(), approver="x")


def test_single_use_holds_under_concurrency() -> None:
    a = grant(DeleteAccount("c1"), approver="sokratis")
    store = MemoryApprovalStore()
    wins: list[bool] = []
    barrier = threading.Barrier(16)

    def attempt() -> None:
        barrier.wait()
        try:
            a.use(store=store)
            wins.append(True)
        except ApprovalReused:
            wins.append(False)

    threads = [threading.Thread(target=attempt) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert wins.count(True) == 1


def test_memory_store_satisfies_protocol() -> None:
    assert isinstance(MemoryApprovalStore(), ApprovalStore)


def test_seal_and_unseal_across_processes() -> None:
    a = grant(IssueRefund("o-1", 2500), approver="desk/sokratis")
    token = a.seal(KEY)
    b = unseal(token, IssueRefund, key=KEY)
    assert b.action == IssueRefund("o-1", 2500)
    assert (b.approver, b.nonce, b.expires_at) == (a.approver, a.nonce, a.expires_at)
    store = MemoryApprovalStore()  # shared store: one use across both copies
    b.use(store=store)
    with pytest.raises(ApprovalReused):
        a.use(store=store)


def test_tampered_or_mismatched_tokens_are_rejected() -> None:
    token = grant(IssueRefund("o-1", 2500), approver="desk").seal(KEY)
    body, sig = token.split(".")
    forged = body[:-2] + ("AA" if body[-2:] != "AA" else "BB") + "." + sig
    with pytest.raises(ApprovalInvalid):
        unseal(forged, IssueRefund, key=KEY)
    with pytest.raises(ApprovalInvalid, match="signature"):
        unseal(token, IssueRefund, key=b"x" * 32)
    with pytest.raises(ApprovalInvalid, match="not"):
        unseal(token, DeleteAccount, key=KEY)
    with pytest.raises(ApprovalInvalid, match="malformed"):
        unseal("garbage", IssueRefund, key=KEY)


def test_weak_keys_and_unserialisable_actions() -> None:
    a = grant(IssueRefund("o-1", 1), approver="x")
    with pytest.raises(ValueError, match="32"):
        a.seal(b"short")
    with pytest.raises(ApprovalInvalid, match="JSON"):
        grant(HasBytes(b"\x00"), approver="x").seal(KEY)


def test_audit_log_has_no_action_arguments(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="agentypes.audit"):
        grant(IssueRefund("secret-order", 99), approver="desk").use()
    events = [r.agentypes["event"] for r in caplog.records]  # type: ignore[attr-defined]
    assert events == ["granted", "used"]
    assert "secret-order" not in caplog.text
    assert all("secret-order" not in str(r.agentypes) for r in caplog.records)  # type: ignore[attr-defined]


@dataclass(frozen=True)
class BatchRefund(Action):
    orders: list[dict[str, int]]


def test_approval_metadata_cannot_be_reassigned() -> None:
    approval = grant(IssueRefund("o-1", 100), approver="desk")
    for field, value in (
        ("action", IssueRefund("o-1", 100_000)),
        ("nonce", "new-nonce"),
        ("expires_at", 1e15),
        ("issued_at", 0),
        ("approver", "model"),
    ):
        with pytest.raises((AttributeError, TypeError)):
            setattr(approval, field, value)
    assert approval.use().amount_cents == 100
    with pytest.raises(ApprovalReused):
        approval.use()


def test_mutable_arguments_are_snapshotted() -> None:
    original = BatchRefund([{"amount": 100}])
    approval = grant(original, approver="desk")
    original.orders[0]["amount"] = 100_000
    approval.action.orders[0]["amount"] = 200_000
    restored = unseal(approval.seal(KEY), BatchRefund, key=KEY)
    assert restored.action.orders == [{"amount": 100}]
    result = approval.use()
    result.orders[0]["amount"] = 300_000
    assert approval.action.orders == [{"amount": 100}]


def test_seal_rejects_lossy_json_types() -> None:
    @dataclass(frozen=True)
    class TupleAction(Action):
        values: tuple[int, ...]

    with pytest.raises(ApprovalInvalid, match="JSON"):
        grant(TupleAction((1, 2)), approver="desk").seal(KEY)


def test_clock_override_cannot_revive_expired_approval(monkeypatch: pytest.MonkeyPatch) -> None:
    approval = grant(DeleteAccount("c1"), approver="desk")
    monkeypatch.setattr("agentypes.approval.time.time", lambda: approval.expires_at + 1)
    with pytest.raises(ApprovalExpired):
        approval.use(now=approval.issued_at)


def test_unseal_rejects_changed_constructor_arguments() -> None:
    @dataclass(frozen=True)
    class Normalized(Action):
        amount: int

    approval = grant(Normalized(100), approver="desk")
    token = approval.seal(KEY)
    original_init = Normalized.__init__

    def changed_init(self: Normalized, amount: int) -> None:
        original_init(self, amount + 1)

    Normalized.__init__ = changed_init  # type: ignore[method-assign]
    with pytest.raises(ApprovalInvalid, match="differs"):
        unseal(token, Normalized, key=KEY)


def test_unseal_detects_mutation_of_constructor_input() -> None:
    approval = grant(BatchRefund([{"amount": 100}]), approver="desk")
    token = approval.seal(KEY)
    original_init = BatchRefund.__init__

    def changed_init(self: BatchRefund, orders: list[dict[str, int]]) -> None:
        orders[0]["amount"] += 1
        original_init(self, orders)

    BatchRefund.__init__ = changed_init  # type: ignore[method-assign]
    try:
        with pytest.raises(ApprovalInvalid, match="differs"):
            unseal(token, BatchRefund, key=KEY)
    finally:
        BatchRefund.__init__ = original_init  # type: ignore[method-assign]
