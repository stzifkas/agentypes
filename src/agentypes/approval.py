"""Single-use approval capabilities with optional signed transport."""

from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import hmac
import json
import logging
import math
import secrets
import threading
import time
from datetime import timedelta
from typing import Any, Generic, Protocol, TypeVar, cast, final, runtime_checkable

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
@dataclasses.dataclass(frozen=True, slots=True, init=False, eq=False)
class Approved(Generic[A]):
    _action: A
    approver: str
    expires_at: float
    issued_at: float
    nonce: str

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
        object.__setattr__(self, "_action", _snapshot(action))
        object.__setattr__(self, "approver", approver)
        object.__setattr__(self, "nonce", nonce)
        object.__setattr__(self, "issued_at", issued_at)
        object.__setattr__(self, "expires_at", expires_at)

    @property
    def action(self) -> A:
        """Return a detached copy of the approved arguments."""
        return _snapshot(self._action)

    def use(self, *, store: ApprovalStore | None = None, now: float | None = None) -> A:
        """Return the approved action. Raises if expired or already used."""
        action = self.action
        t = time.time()
        if now is not None:
            if not math.isfinite(now):
                raise ApprovalExpired("invalid approval clock")
            t = max(t, now)
        if not math.isfinite(t) or t >= self.expires_at:
            raise ApprovalExpired(f"approval {self.nonce} for {_type_name(self._action)} expired")
        if not (store if store is not None else _default_store).consume(self.nonce, self.expires_at):
            raise ApprovalReused(f"approval {self.nonce} for {_type_name(self._action)} was already used")
        audit.info("approval.used", extra={"agentypes": _audit_fields(self, "used", action)})
        return action

    def seal(self, key: bytes) -> str:
        """Serialise to an HMAC-SHA256 signed token (not encrypted: do not put
        secrets in action fields)."""
        _check_key(key)
        payload = {
            "v": 1,
            "type": _type_name(self._action),
            "args": _json_args(self._action),
            "approver": self.approver,
            "nonce": self.nonce,
            "iat": self.issued_at,
            "exp": self.expires_at,
        }
        try:
            raw = _canonical_json(payload).encode()
        except (TypeError, ValueError) as e:
            raise ApprovalInvalid(f"action fields must be JSON-serialisable to seal: {e}") from e
        body = _b64(raw)
        return f"{body}.{_b64(_sign(key, body))}"

    def __repr__(self) -> str:
        return f"Approved({_type_name(self._action)}, approver={self.approver!r}, nonce={self.nonce})"


def grant(action: A, *, approver: str, ttl: timedelta = DEFAULT_TTL) -> Approved[A]:
    """Record that ``approver`` approved exactly ``action``. Call it from your
    human-in-the-loop code, never from a tool the model can call (lint AT002)."""
    if not isinstance(approver, str) or not approver:
        raise ValueError("approver is required")
    if ttl <= timedelta(0):
        raise ValueError("ttl must be positive")
    _check_action(action)
    now = time.time()
    approved = Approved(action, approver, secrets.token_urlsafe(16), now, now + ttl.total_seconds(), _GRANT_KEY)
    audit.info("approval.granted", extra={"agentypes": _audit_fields(approved, "granted", action)})
    return approved


def unseal(token: str, action_type: type[A], *, key: bytes) -> Approved[A]:
    """Restore an approval sealed with ``Approved.seal``. Verifies the signature
    and the action type. Expiry and single use are checked by ``use()``."""
    _check_key(key)
    try:
        body, sig = token.split(".")
        if not hmac.compare_digest(_unb64(sig), _sign(key, body)):
            raise ApprovalInvalid("bad signature")
        decoded = json.loads(_unb64(body))
    except ApprovalInvalid:
        raise
    except Exception as e:
        raise ApprovalInvalid(f"malformed approval token: {e}") from e
    try:
        if not isinstance(decoded, dict):
            raise ApprovalInvalid("unsupported token version")
        payload = cast(dict[str, Any], decoded)
        if type(payload.get("v")) is not int or payload["v"] != 1:
            raise ApprovalInvalid("unsupported token version")
        if payload["type"] != _type_name_of(action_type):
            raise ApprovalInvalid(f"token approves {payload['type']}, not {_type_name_of(action_type)}")
        approver, nonce = payload["approver"], payload["nonce"]
        issued_at, expires_at = payload["iat"], payload["exp"]
        if not all(type(v) is str and v for v in (approver, nonce)):
            raise ApprovalInvalid("invalid approver or nonce")
        if not all(type(v) in (float, int) and math.isfinite(v) for v in (issued_at, expires_at)):
            raise ApprovalInvalid("invalid token timestamps")
        if expires_at <= issued_at:
            raise ApprovalInvalid("invalid approval lifetime")
        args = payload["args"]
        if not isinstance(args, dict):
            raise ApprovalInvalid("invalid action arguments")
        signed_args = _canonical_json(args)
        action = action_type(**args)
        _check_action(action)
        if _canonical_json(_json_args(action)) != signed_args:
            raise ApprovalInvalid("reconstructed action differs from signed arguments")
        return Approved(action, approver, nonce, issued_at, expires_at, _GRANT_KEY)
    except (KeyError, TypeError, ValueError, OverflowError) as e:
        raise ApprovalInvalid(f"invalid approval payload: {e}") from e


def _audit_fields(approved: Approved[Any], event: str, action: Action) -> dict[str, Any]:
    return {
        "event": event,
        "action_type": _type_name(action),
        "approver": approved.approver,
        "nonce": approved.nonce,
        "expires_at": approved.expires_at,
    }


def _snapshot(action: A) -> A:
    # Action classes and their copy hooks are trusted application code.
    return copy.deepcopy(action)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _json_value(value: object) -> bool:
    if value is None or type(value) in (str, bool, int):
        return True
    if type(value) is float:
        return math.isfinite(value)
    if type(value) is list:
        return all(_json_value(v) for v in cast(list[object], value))
    if type(value) is dict:
        return all(type(k) is str and _json_value(v) for k, v in cast(dict[object, object], value).items())
    return False


def _json_args(action: Action) -> dict[str, Any]:
    args = {f.name: getattr(action, f.name) for f in dataclasses.fields(action)}
    try:
        if _json_value(args):
            return args
    except RecursionError as e:
        raise ApprovalInvalid("cyclic action fields cannot be sealed as JSON") from e
    raise ApprovalInvalid("action fields must be losslessly JSON-serialisable to seal")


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
