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

These hold for code that type-checks under pyright or ty (or mypy plus `agentypes-lint`), passes `agentypes-lint` with no errors, builds its agents through `check_toolset` or an adapter, and has no `cast`, `# type: ignore`, `Any` or `unsafe_text()` on the path in question.

| | Guarantee | Mechanism |
|---|---|---|
| G1 | A function parameter typed with a brand only receives values produced by a `@sanitizer` function. | Type checker + AT001, AT005 |
| G2 | A parameter typed `Prompt` only receives text written in your source code, with runtime data confined to fenced blocks. | `LiteralString` in pyright/ty, AT003 |
| G3 | A function taking `Approved[A]` only runs with an approval for exactly an `A`, with the arguments that were approved, before it expires, once per approval store. | Type checker + runtime checks in `use()` |
| G4 | A sealed approval cannot be forged or altered without the signing key. | HMAC-SHA256, constant-time comparison |
| G5 | An agent built through agentypes has the framework's approval gate on for every tool declared destructive, and no agent holds all three trifecta legs as declared. | `check_toolset` (AP001 to AP003), adapters |
| G6 | Third-party text wrapped in `Untrusted` cannot be implicitly converted to `str`, formatted, concatenated or JSON-encoded. | Type checker + runtime `TypeError` |

## Not guaranteed

* **Model behaviour.** Fencing data in random-tag blocks lowers prompt-injection success; it does not prevent it. A model reading injected text can still give a wrong *answer*. The structural guarantees (G1, G3, G5) are what stop it from *doing* harm.
* **Honest labels.** A tool declared `READ_ONLY` that writes, or a sanitizer that accepts anything, defeats the checks built on it. Review labels and sanitizers like security code.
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
