"""Approval as a capability.

An ``Action`` subclass is a frozen dataclass holding the exact arguments of a
consequential operation. A human (or your policy code) approves *that object*
with ``grant()``, which returns ``Approved[ThatAction]``. Functions that perform
the operation take ``Approved[ThatAction]`` and read their arguments from
``approved.use()``, so the arguments cannot drift from what was approved.

Type checkers reject a missing approval or an approval for a different
action. At runtime an approval:

* expires (``ttl``, default 15 minutes),
* can be used once, tracked by nonce in an ``ApprovalStore`` (in-memory by
  default; plug in Redis or your database when approval and execution happen
  in different processes),
* can be sealed into an HMAC-signed token with ``seal()`` and restored with
  ``unseal()``, for human-in-the-loop flows that pause and resume (LangGraph
  interrupts, Pydantic AI deferred tools, a web UI approving for a worker).

Every grant and use is logged on the ``agentypes.audit`` logger. Action
arguments are not logged (they often hold personal data).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
from datetime import timedelta
from typing import Any, Generic, Protocol, TypeVar, final, runtime_checkable

__all__ = [
    "Action",
    "ApprovalError",
    "ApprovalExpired",
    "ApprovalInvalid",
    "ApprovalReused",
    "ApprovalStore",
    "Approved",
    "MemoryApprovalStore",
    "grant",
    "unseal",
]

audit = logging.getLogger("agentypes.audit")

DEFAULT_TTL = timedelta(minutes=15)
_MIN_KEY_BYTES = 32


@dataclasses.dataclass(frozen=True)
class Action:
    """Base class for approvable actions. Subclass with ``@dataclass(frozen=True)``.
    Fields must be JSON-serialisable (str, int, float, bool, None, lists, dicts)
    if you want to ``seal()`` the approval."""


A = TypeVar("A", bound=Action)


class ApprovalError(Exception):
    """Base class for approval failures."""


class ApprovalReused(ApprovalError):
    pass


class ApprovalExpired(ApprovalError):
    pass


class ApprovalInvalid(ApprovalError):
    """Bad signature, tampered token, wrong action type or unusable action."""


@runtime_checkable
class ApprovalStore(Protocol):
    def consume(self, nonce: str, expires_at: float) -> bool:
        """Atomically record ``nonce`` as used. Return False if it was already used.
        Entries may be forgotten after ``expires_at`` (expired approvals are
        rejected before the store is asked)."""
        ...


class MemoryApprovalStore:
    """Thread-safe, single-process store. Use a shared store (Redis ``SET NX PX``,
    a database unique constraint) when more than one process executes actions."""

    def __init__(self) -> None:
        self._used: dict[str, float] = {}
        self._lock = threading.Lock()

    def consume(self, nonce: str, expires_at: float) -> bool:
        now = time.time()
        with self._lock:
            if len(self._used) > 1024:
                self._used = {n: exp for n, exp in self._used.items() if exp > now}
            if nonce in self._used:
                return False
            self._used[nonce] = expires_at
            return True


_default_store = MemoryApprovalStore()
_GRANT_KEY = object()


@final
class Approved(Generic[A]):
    __slots__ = ("action", "approver", "expires_at", "issued_at", "nonce")

    def __init__(
        self,
        action: A,
        approver: str,
        nonce: str,
        issued_at: float,
        expires_at: float,
        _key: object,
    ) -> None:
        if _key is not _GRANT_KEY:
            raise PermissionError("create approvals with agentypes.grant() or agentypes.unseal()")
        self.action: A = action
        self.approver = approver
        self.nonce = nonce
        self.issued_at = issued_at
        self.expires_at = expires_at

    def use(self, *, store: ApprovalStore | None = None, now: float | None = None) -> A:
        """Return the approved action. Raises if expired or already used."""
        t = time.time() if now is None else now
        if t >= self.expires_at:
            raise ApprovalExpired(f"approval {self.nonce} for {_type_name(self.action)} expired")
        if not (store or _default_store).consume(self.nonce, self.expires_at):
            raise ApprovalReused(f"approval {self.nonce} for {_type_name(self.action)} was already used")
        audit.info("approval.used", extra={"agentypes": _audit_fields(self, "used")})
        return self.action

    def seal(self, key: bytes) -> str:
        """Serialise to an HMAC-SHA256 signed token (not encrypted: do not put
        secrets in action fields)."""
        _check_key(key)
        payload = {
            "v": 1,
            "type": _type_name(self.action),
            "args": dataclasses.asdict(self.action),
            "approver": self.approver,
            "nonce": self.nonce,
            "iat": self.issued_at,
            "exp": self.expires_at,
        }
        try:
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        except (TypeError, ValueError) as e:
            raise ApprovalInvalid(f"action fields must be JSON-serialisable to seal: {e}") from e
        body = _b64(raw)
        return f"{body}.{_b64(_sign(key, body))}"

    def __repr__(self) -> str:
        return f"Approved({_type_name(self.action)}, approver={self.approver!r}, nonce={self.nonce})"


def grant(action: A, *, approver: str, ttl: timedelta = DEFAULT_TTL) -> Approved[A]:
    """Record that ``approver`` approved exactly ``action``. Call it from your
    human-in-the-loop code, never from a tool the model can call (lint AT002)."""
    if not approver:
        raise ValueError("approver is required")
    if ttl <= timedelta(0):
        raise ValueError("ttl must be positive")
    _check_action(action)
    now = time.time()
    approved = Approved(action, approver, secrets.token_urlsafe(16), now, now + ttl.total_seconds(), _GRANT_KEY)
    audit.info("approval.granted", extra={"agentypes": _audit_fields(approved, "granted")})
    return approved


def unseal(token: str, action_type: type[A], *, key: bytes) -> Approved[A]:
    """Restore an approval sealed with ``Approved.seal``. Verifies the signature
    and the action type. Expiry and single use are checked by ``use()``."""
    _check_key(key)
    try:
        body, sig = token.split(".")
        if not hmac.compare_digest(_unb64(sig), _sign(key, body)):
            raise ApprovalInvalid("bad signature")
        payload = json.loads(_unb64(body))
    except ApprovalInvalid:
        raise
    except Exception as e:
        raise ApprovalInvalid(f"malformed approval token: {e}") from e
    if payload.get("v") != 1:
        raise ApprovalInvalid("unsupported token version")
    if payload["type"] != _type_name_of(action_type):
        raise ApprovalInvalid(f"token approves {payload['type']}, not {_type_name_of(action_type)}")
    try:
        action = action_type(**payload["args"])
    except TypeError as e:
        raise ApprovalInvalid(f"cannot rebuild {payload['type']}: {e}") from e
    _check_action(action)
    return Approved(
        action,
        str(payload["approver"]),
        str(payload["nonce"]),
        float(payload["iat"]),
        float(payload["exp"]),
        _GRANT_KEY,
    )


def _audit_fields(approved: Approved[Any], event: str) -> dict[str, Any]:
    return {
        "event": event,
        "action_type": _type_name(approved.action),
        "approver": approved.approver,
        "nonce": approved.nonce,
        "expires_at": approved.expires_at,
    }


def _check_action(action: Action) -> None:
    cls = type(action)
    if not isinstance(action, Action):
        raise TypeError(f"{cls.__name__} must subclass agentypes.Action")
    params = cls.__dict__.get("__dataclass_params__")
    if params is None or not params.frozen:
        raise TypeError(f"{cls.__name__} must be decorated with @dataclass(frozen=True)")


def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) < _MIN_KEY_BYTES:
        raise ValueError(f"approval signing key must be at least {_MIN_KEY_BYTES} random bytes")


def _sign(key: bytes, body: str) -> bytes:
    return hmac.new(key, body.encode(), hashlib.sha256).digest()


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _type_name(action: Action) -> str:
    return _type_name_of(type(action))


def _type_name_of(cls: type) -> str:
    return f"{cls.__module__}.{cls.__qualname__}"
