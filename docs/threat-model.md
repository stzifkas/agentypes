# Threat model

What agentypes protects, against whom, and where its protection ends. Read this before relying on it for anything that matters.

## Setting

A Python application calls language models and lets them influence actions: calling tools, sending messages, changing records. agentypes checks the application's code, not the model.

## Attacker

The attacker controls some text that reaches a model: web pages, emails, documents, retrieved chunks, tool results, MCP server output and annotations, and in multi-tenant or public deployments the user's own messages. The attacker **cannot** change your source code, your CI, your approval signing key or your approval store.

## Assets

* Private data the application can read.
* Actions with side effects (payments, deletions, messages, writes).
* The integrity of the instructions the application gives its models.

## Guarantees

These are intended properties of code that uses the library at its trust boundaries. Type checking and linting are necessary but not sufficient: the AST checks are heuristic, tool declarations must be accurate, and the trusted application must consume approvals at the privileged operation. The table describes the covered cases, not a proof of arbitrary Python programs.

| | Guarantee | Mechanism |
|---|---|---|
| G1 | Brand creation outside a sanitizer is flagged in supported syntax. | Type checker + AT001, AT005 |
| G2 | Literal instructions and explicit fenced data are supported; common dynamic construction is flagged. | `LiteralString` in pyright/ty, AT003 |
| G3 | `use()` returns a detached copy of the approved action before expiry, at most once per shared store. | Type checker + runtime checks in `use()` |
| G4 | A sealed approval cannot be forged or altered without the signing key. | HMAC-SHA256, constant-time comparison |
| G5 | Adapters enable approval for declared destructive tools unless explicitly waived; AP003 rejects the declared combined tool and agent-context exposure. | `check_toolset` (AP001 to AP003), adapters |
| G6 | Third-party text wrapped in `Untrusted` cannot be implicitly converted to `str`, formatted, concatenated or JSON-encoded. | Type checker + runtime `TypeError` |

## Not guaranteed

* **Model behaviour.** Fencing data in random-tag blocks lowers prompt-injection success; it does not prevent it. A model reading injected text can still give a wrong *answer*. The structural checks reduce the available harmful paths when the application correctly uses them.
* **Honest labels.** A tool declared `READ_ONLY` that writes, or a sanitizer that accepts anything, defeats the checks built on it. Review labels and sanitizers like security code.
* **Incomplete static analysis.** AT002 follows direct calls to uniquely named module-level helpers in the same file. AT003 tracks common string-building expressions through simple assignments. Neither resolves arbitrary imports, aliases, dynamic dispatch, control flow or inter-module data flow. False positives and negatives are possible.
* **Undeclared exposure.** AP003 cannot infer conversation history, user input, retrieved data or other agents. Declare these with `exposure=` on the toolset or adapter. Unlabeled tools have unknown exposure.
* **Approval context.** Signed tokens bind the action fields and type, not a separate workflow, tenant or recipient session. Bind such identifiers in the action and enforce them at the sink.
* **Trusted action classes.** In-process snapshots depend on correct `deepcopy` behaviour. Python introspection, private attributes and arbitrary application code are not a security sandbox.
* **Escape hatches.** `cast`, `# type: ignore`, `Any`, `untrusted._text`, `# noqa` and code outside the type-checked tree are all invisible bypasses. Track them in review; grep for them in CI.
* **Code paths agentypes never sees.** Framework defaults, prompts set in configuration files, tools registered without an adapter.
* **Single use across processes** unless every executor shares one `ApprovalStore` (see [approvals](approvals.md)).
* **Confidentiality of sealed approvals.** Tokens are signed, not encrypted; do not put secrets in `Action` fields.

## Assumptions

* The type checker and `agentypes-lint` run in CI and block merges.
* The approval signing key is at least 32 random bytes from a secret manager. Rotating it invalidates outstanding tokens, which are short-lived by design (15 minutes by default).
* Audit logs from `agentypes.audit` are shipped somewhere tamper-evident if you need them as evidence.

## Reporting a weakness

See [SECURITY.md](../SECURITY.md).
