# agentypes

Make unsafe LLM-agent code a type error.

agentypes encodes agent-safety rules in ordinary Python types, so the checkers you already run (pyright, ty, mypy) reject code that lets model output reach a dangerous argument, puts runtime text in a system prompt, or runs a consequential action without approval. A small linter and a build-time policy check cover what types cannot see.

**Principle:** plain `str` is untrusted. Trust is a type you have to earn.

> Status: alpha (0.x). The public API is listed in `tests/test_public_api.py`; breaking changes bump the minor version and are listed in the [changelog](CHANGELOG.md).

## Install

```
pip install agentypes                       # core, no dependencies
pip install "agentypes[pydantic-ai]"        # or [openai-agents], [langchain], [mcp], [pydantic]
```

Python 3.11 to 3.14.

## Thirty-second tour

```python
from dataclasses import dataclass
from typing import NewType
from agentypes import (
    Action,
    Approved,
    Exposure,
    Fenced,
    Prompt,
    Untrusted,
    ADDITIVE,
    READ_ONLY,
    fence,
    grant,
    sanitizer,
    tool_spec,
)
from agentypes.adapters.pydantic_ai import tools

# 1. Brands: dangerous arguments only accept values from a sanitizer.
CustomerEmail = NewType("CustomerEmail", str)


@sanitizer
def email_of(customer_id: str) -> CustomerEmail | None: ...  # from your records


def send(to: CustomerEmail, body: str) -> None: ...


send(llm_output, "hi")  # type error in pyright, ty and mypy

# 2. Prompts: literals plus fenced data, never f-strings.
system = Prompt.compose("Classify the ticket.", ticket=Untrusted(text, source="user"))


# 3. Tools declare their effects once; adapters switch on each framework's approval gate.
@tool_spec(effects=READ_ONLY, exposure=Exposure.PRIVATE_DATA)
def lookup_order(order_id: str) -> str: ...


@tool_spec(effects=READ_ONLY)
def fetch_article(slug: str) -> Fenced:  # counts as untrusted input
    return fence(Untrusted(download(slug), source="web"))


@tool_spec(effects=ADDITIVE, exposure=Exposure.EXTERNAL_COMMS)
def email_customer(customer_id: str, body: str) -> str: ...


tools(lookup_order, fetch_article, email_customer)  # PolicyError AP003: lethal trifecta


# 4. Actions your code runs need an approval for exactly that action.
@dataclass(frozen=True)
class IssueRefund(Action):
    order_id: str
    amount_cents: int


def issue_refund(approved: Approved[IssueRefund]) -> None:
    r = approved.use()  # arguments come from the approval; expires; single use


issue_refund(grant(IssueRefund("o-991", 2500), approver="desk/maria"))
```

A runnable version is in [`examples/support_agent.py`](examples/support_agent.py) (no API keys needed).

## What it checks

| Mechanism | Stops | Enforced by |
|---|---|---|
| `NewType` brands + `@sanitizer` | model-chosen text reaching a recipient, URL, path, query | all three checkers; AT001, AT005 |
| `Untrusted` | third-party text being concatenated, formatted, logged or passed as `str` | all three checkers; runtime `TypeError` |
| `Prompt` | runtime text in an instruction slot | pyright, ty; AT003 (covers mypy) |
| `Action`, `Approved[A]`, `grant()`, `seal()`/`unseal()` | actions without approval, with altered arguments, expired or replayed | all three checkers; runtime |
| `@tool_spec` + adapters | destructive tools without approval; private data + untrusted input + external comms in one agent | AP001 to AP003 when the agent is built |
| `parse_args()` | the `Any` from `json.loads(tool_call.arguments)` that switches checking off | types |

Checker support, measured by `tests/run_checkers.py` on every CI run:

| | pyright | ty | mypy |
|---|---|---|---|
| bad cases caught | 15/15 | 15/15 | 13/15 (no `LiteralString`; AT003 covers it) |
| false positives | 0 | 0 | 0 |

Pyright or ty is recommended.

## The linter

```
agentypes-lint .                        # text
agentypes-lint . --format sarif -o agentypes.sarif   # GitHub code scanning, other SARIF tools
agentypes-lint . --format github        # annotations in GitHub Actions logs
agentypes-lint --explain AT003
agentypes-lint --list-rules
```

Exit codes: 0 clean, 1 errors found, 2 usage or configuration error. Suppress one line with `# noqa: AT001`.

```toml
[tool.agentypes.lint]
ignore = ["AT006"]
extend-exclude = ["migrations"]
severity = { AT004 = "error" }
brands = ["CustomerEmail"]        # brands declared outside the linted paths
```

As a pre-commit hook:

```yaml
- repo: https://github.com/stzifkas/agentypes
  rev: v0.1.0
  hooks:
    - id: agentypes-lint
```

## Standards

* **OWASP Top 10 for Agentic Applications 2026** and **CWE**: every rule is mapped (for example AT003 to ASI01 and CWE-1427, *Improper Neutralization of Input Used for LLM Prompting*), and the mappings are emitted as SARIF tags. See the [rules reference](docs/rules.md).
* **SARIF 2.1.0** output with rule metadata, help links and `security-severity`.
* **MCP tool annotations**: `Effects` mirrors `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`, including the spec's worst-case defaults. Hints from untrusted servers are ignored, as the spec advises.
* **PEP 561** typed package, **PEP 675** `LiteralString`.

## Documentation

* [Rules reference](docs/rules.md): every check, with examples and fixes.
* [Threat model](docs/threat-model.md): what is guaranteed, under which assumptions, and what is not.
* [Approvals in production](docs/approvals.md): pause-and-resume flows, signed tokens, shared stores, audit log.
* [Design notes](docs/design.md): the framework survey behind the types, and prior art.

## Limits

Types check your code, not the model. Fenced data lowers prompt-injection success but does not prevent it; the guarantees come from brands at sinks, approvals and splitting agents. `cast`, `# type: ignore`, `Any` and `unsafe_text()` are bypasses that review must catch. Details are in the [threat model](docs/threat-model.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

MIT licensed.
