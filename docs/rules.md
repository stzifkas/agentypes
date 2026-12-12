# Rules reference

agentypes reports two families of findings:

* **AT** codes come from `agentypes-lint`, a static check of your source.
* **AP** codes come from the toolset policy (`check_toolset`, `find_violations`, every adapter), raised when an agent is built.

Each rule maps to the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) (ASI IDs) and to [MITRE CWE](https://cwe.mitre.org/) where one fits. The same mappings appear as tags in SARIF output, so GitHub code scanning and other SARIF consumers can filter by them.

| Code | Name | Severity | OWASP | CWE |
|---|---|---|---|---|
| AT000 | parse-error | error | | |
| AT001 | brand-outside-sanitizer | error | ASI02 | CWE-20 |
| AT002 | self-approval | error | ASI03 | CWE-863 |
| AT003 | dynamic-instructions | error | ASI01 | CWE-1427 |
| AT004 | unlabeled-tool | warning | ASI02 | |
| AT005 | brand-in-model | error | ASI02 | CWE-20 |
| AT006 | unsafe-text-exit | note | ASI01 | CWE-1427 |
| AP001 | unlabeled-tool-in-agent | error | ASI02 | |
| AP002 | destructive-without-approval | error | ASI02 | CWE-862 |
| AP003 | lethal-trifecta | error | ASI01, ASI02 | CWE-200 |

Suppress a lint finding on one line with `# noqa: AT001` (several codes: `# noqa: AT001, AT003`). If you also run ruff, add `external = ["AT"]` to `[tool.ruff.lint]` so ruff leaves these codes alone.

---

## AT000

**parse-error** | error

The file could not be parsed, so nothing in it was checked. Fix the syntax error; a file the linter cannot read is a file it cannot vouch for.

---

## AT001

**brand-outside-sanitizer** | error | ASI02 | CWE-20

A brand (a `typing.NewType` used as the type of a dangerous argument) is created outside a function marked `@sanitizer`. Type checkers accept `RecipientEmail(anything)`, so this is the one place a brand can be forged.

```python
RecipientEmail = NewType("RecipientEmail", str)


def reply(llm_text: str) -> None:
    send_email(RecipientEmail(llm_text), "hi")  # AT001


@sanitizer
def recipient_of(customer_id: str) -> RecipientEmail | None:
    addr = db.email_for(customer_id)  # value from your records
    return RecipientEmail(addr) if addr else None  # fine
```

Brands declared in files you do not lint can be listed in `brands = [...]` in the config.

---

## AT002

**self-approval** | error | ASI03 | CWE-863

`grant()` is called directly or through same-module, directly named helpers inside a function the model can call (a framework tool or a `@tool_spec` function). The model could then approve its own actions. Call `grant()` only in human-in-the-loop code: the handler for your approval UI, an interrupt resume, a policy engine.

```python
@tool_spec(effects=DESTRUCTIVE)
def refund(order_id: str, cents: int) -> str:
    return issue_refund(grant(IssueRefund(order_id, cents), approver="model"))  # AT002
```

---

## AT003

**dynamic-instructions** | error | ASI01 | CWE-1427

An instruction slot is built from runtime text: an f-string, `+`, `%` or `.format()` passed to `instructions=`, `system_prompt=` or `system=`, or `Prompt()` called with a non-literal. Text the model treats as instructions should come from your source code; everything else goes into fenced data slots.

```python
Agent(instructions=f"Help {user.name} with {ticket}")  # AT003
Agent(instructions=Prompt.compose("Help the user with the ticket.", name=user.name, ticket=ticket))  # fine
```

Simple assignments of these expressions are also tracked within a file. This is a conservative heuristic, not general taint analysis.

Pyright and ty already reject `Prompt(non_literal)` through `LiteralString`; this rule also covers mypy, which does not enforce `LiteralString`, and framework arguments typed as plain `str`. Extra argument names can be added with `prompt-kwargs`.

---

## AT004

**unlabeled-tool** | warning | ASI02

A function registered with a framework tool decorator (`@tool`, `@agent.tool`, `@agent.tool_plain`, `@function_tool`) has no `@tool_spec`. Its effects and approval requirement are undeclared, so nothing can check them. Add `@tool_spec(effects=..., exposure=...)` and build the agent through an adapter. Extra decorator names can be added with `tool-decorators`.

---

## AT005

**brand-in-model** | error | ASI02 | CWE-20

A brand is the type of a pydantic model field. Validating input into that model, for example a model's structured output, creates brand values without a sanitizer. Type the field as `str` and convert it in a sanitizer.

```python
class Extracted(BaseModel):
    recipient: RecipientEmail  # AT005: the model's output becomes a "vetted" address
```

---

## AT006

**unsafe-text-exit** | note | ASI01 | CWE-1427

`Untrusted.unsafe_text(reason=...)` takes text out of its wrapper. That is sometimes right (rendering, storage), so this is a note, listed for review: check that the destination is not a prompt, a command or another sink.

---

## AP001

**unlabeled-tool-in-agent** | error | ASI02

A tool without `@tool_spec` was given to an agent. agentypes treats its effects as worst case (approval stays on) but cannot know its exposure, so it cannot take part in the trifecta check. Label it, or pass `allow_unlabeled=True` while migrating and accept that gap.

---

## AP002

**destructive-without-approval** | error | ASI02 | CWE-862

A tool whose effects are destructive has `requires_approval=False` and no `waive_reason`. Either let approval default to on, or record why it is safe:

```python
@tool_spec(effects=DESTRUCTIVE, requires_approval=False, waive_reason="cache is rebuildable")
def purge_cache() -> str: ...
```

---

## AP003

**lethal-trifecta** | error | ASI01, ASI02 | CWE-200

One agent holds a tool with access to private data, a tool that brings in untrusted content (anything returning `Fenced`, or labelled `UNTRUSTED_INPUT`) and a tool that can communicate externally. Text injected through the second can make the agent use the first and third to send your data out. Split the work across agents so that none holds all three, or drop a leg. The error lists which tools supply which leg.

Agent context can contribute exposure via `check_toolset(tools, exposure=Exposure.UNTRUSTED_INPUT)` or the equivalent adapter keyword. Declare conversation history, retrieved documents and other non-tool sources explicitly.
