# Approvals in production

Two ways to put a human (or a policy) in front of consequential actions, depending on who calls the action.

| Who calls the action | Use | What enforces it |
|---|---|---|
| The framework, because the model asked for a tool | `@tool_spec` + an adapter | The framework's own gate: Pydantic AI `requires_approval`, OpenAI Agents SDK `needs_approval`, LangChain `HumanInTheLoopMiddleware` |
| Your code, after a model decided something | `Action` + `grant()` + `Approved[A]` | The type checker (you cannot call it without an approval for that action) and `use()` at runtime |

## Same process

```python
@dataclass(frozen=True)
class IssueRefund(Action):
    order_id: str
    amount_cents: int


def issue_refund(approved: Approved[IssueRefund]) -> None:
    r = approved.use()  # expired or reused -> exception
    payments.refund(r.order_id, r.amount_cents)


action = IssueRefund("o-991", 2500)
if ui.confirm(action):  # your human-in-the-loop step
    issue_refund(grant(action, approver=ui.user_id, ttl=timedelta(minutes=5)))
```

## Pause and resume (LangGraph interrupts, queues, web approvals)

Approval and execution usually happen in different requests or processes. Seal the approval into a signed token where the human approves, and unseal it where the action runs.

```python
from langgraph.types import Command, interrupt

KEY = settings.APPROVAL_KEY  # >= 32 random bytes, from your secret manager


def refund_node(state: State) -> dict[str, str]:
    action = IssueRefund(state["order_id"], state["amount_cents"])
    reply = interrupt({"needs_approval": dataclasses.asdict(action)})  # graph pauses here
    if "token" not in reply:
        return {"status": "rejected"}
    approved = unseal(reply["token"], IssueRefund, key=KEY)  # signature + type checked
    issue_refund(approved)  # expiry + single use checked
    return {"status": "refunded"}


# In the approval endpoint, after the human clicks "approve":
token = grant(IssueRefund(order_id, amount_cents), approver=user.id).seal(KEY)
graph.invoke(Command(resume={"token": token}), config=thread_config)
```

The signature binds the token's action type and arguments. Altering those fields invalidates the signature, but a valid token for another order can still be presented to this node. If the workflow expects a particular order, tenant or operation, compare that context against `approved.action` before consuming the approval. Include any required context identifiers in the action itself.

Approvals snapshot the action at grant time. Reading `approved.action` or calling `use()` returns a detached copy; modifying the original or the returned copy does not modify the approved snapshot. Action classes and their copy hooks must be trusted. Sealing accepts lossless JSON fields only (finite numbers, strings, booleans, null, lists and string-keyed dictionaries).

## Single use across processes

The default `MemoryApprovalStore` is per process. With several workers, give `use()` a shared store. Anything with an atomic "insert if absent" works:

```python
class RedisApprovalStore:
    def __init__(self, redis: Redis) -> None:
        self.redis = redis

    def consume(self, nonce: str, expires_at: float) -> bool:
        ttl_ms = max(1, int((expires_at - time.time()) * 1000))
        return bool(self.redis.set(f"agentypes:approval:{nonce}", 1, nx=True, px=ttl_ms))


approved.use(store=RedisApprovalStore(redis))
```

With SQL, insert the nonce into a table with a unique constraint and return `False` on the integrity error.

## Audit trail

Every `grant()` and `use()` emits an INFO record on the `agentypes.audit` logger with an `agentypes` attribute: event, action type, approver, nonce, expiry. Action arguments are deliberately left out, since they often hold personal data; log them yourself if your retention rules allow it.
