# Design notes

Why agentypes looks the way it does. For what it guarantees, see the [threat model](threat-model.md).

**Principle:** plain `str` is untrusted. Trust is a type you have to earn.

agentypes does not ship its own type checker. It encodes agent-safety rules in ordinary Python types (`NewType`, `LiteralString`, generics, `@final` classes) so that pyright, ty and mypy enforce them with no plugin, and adds a small linter and a build-time policy check for what types cannot express.

## What the survey found

Read directly from the installed packages in December 2026 (OpenAI SDK 3.67, Anthropic SDK 2.20, LangChain 1.6 / LangGraph 1.3, Pydantic AI 2.80, OpenAI Agents SDK 0.27, MCP Python SDK 2.3).

| Stack | What the model hands you | Instructions slot | Approval hook |
|---|---|---|---|
| OpenAI SDK | `message.content: str \| None`; tool-call `arguments: str` (raw JSON) | plain `str` | none |
| Anthropic SDK | `TextBlock.text: str`; `ToolUseBlock.input: dict[str, object]` | plain `str` | none |
| LangChain / LangGraph | `AIMessage.content: str \| list[str \| dict[Any, Any]]`; `tool_call.args: dict[str, Any]` | `create_agent(system_prompt=str)` | `HumanInTheLoopMiddleware(interrupt_on={"tool_name": True})`, keyed by name |
| Pydantic AI | typed `output_type`, else `str` | `instructions` / `system_prompt`: `str` | `Tool(requires_approval: bool)`, `ApprovalRequired`, `RunContext.tool_call_approved` |
| OpenAI Agents SDK | `str` or `output_type` | `instructions: str \| Callable[..., str]` | `function_tool(needs_approval: bool \| Callable)` |
| MCP Python SDK | tool results | n/a | `ToolAnnotations(read_only_hint, destructive_hint, idempotent_hint, open_world_hint)`: hints only, worst-case defaults |

Four conclusions drive the design:

1. **Everything the model produces arrives as `str` or `Any`.** Nothing distinguishes text you wrote from text a model, user or web page wrote. `json.loads(tool_call.arguments)` returns `Any`, which switches type checking off for everything downstream.
2. **Instruction slots are plain `str` in every framework.** `instructions=f"Context: {ticket}"` type-checks everywhere.
3. **Every framework has an approval switch, and nothing ties it to what the tool does.** It is a per-tool boolean, or a dict keyed by tool name that silently misses the next destructive tool someone adds.
4. **Effect metadata exists but is decorative.** MCP hints and Pydantic AI annotations describe tools; nothing enforces them.

## The type set

| Type / API | Stops | Enforced by |
|---|---|---|
| `NewType` brands + `@sanitizer` | model-chosen text reaching a dangerous argument (recipient, URL, SQL, path) | all three checkers; lint AT001 for brands minted outside a sanitizer |
| `Untrusted` | third-party text being concatenated, logged or passed as `str` | all three checkers; at runtime `str()` and f-strings raise |
| `Prompt`, `Prompt.compose(...)`, `Prompt.concat(...)` | runtime text in an instruction slot; data goes into fenced slots | pyright, ty; mypy via lint AT003 |
| `Fenced`, `fence()` | untrusted tool results entering context unmarked | type + tool policy (a tool returning `Fenced` counts as untrusted input) |
| `Action`, `Approved[A]`, `grant()` | your code executing a model-chosen action without approval, or with arguments that differ from what was approved | all three checkers; runtime single use; lint AT002 |
| `@tool_spec(effects=..., exposure=...)` | destructive tools without approval; the lethal trifecta in one agent | `PolicyError` when the agent is built; adapters switch on each framework's own approval gate |
| `parse_args(raw, Model)` | the `Any` hole at the tool-call boundary | turns any SDK's argument shape into a typed model |

`Effects` mirrors MCP's annotations with MCP's worst-case defaults. `Exposure` labels the trifecta legs: `PRIVATE_DATA`, `UNTRUSTED_INPUT`, `EXTERNAL_COMMS`.

## Why not a checker plugin

Pyright and ty have no plugin API, and most editors run pyright. Rules expressed as plain types work in every checker and every editor on day one; a mypy plugin would reach a fraction of users.

## Why fencing is not the main defence

Random-tag data blocks (after Microsoft's Spotlighting) make injected instructions less likely to be followed, never impossible. The guarantees come from structure instead: brands at sinks, approvals for actions, and splitting agents so that none holds private data, untrusted input and external communication together.

## Prior art

- `markupsafe.Markup` and Django `SafeString`: trust as a type. PEP 675 `LiteralString`.
- Microsoft Spotlighting: random-tag data marking.
- Gabriel Anhaia, *Make Prompt Injection a Type Error* (DEV, Dec 2026): the `Untrusted` plus literal-instructions idea as a pattern. agentypes packages it and adds approvals, effects, adapters and lint.
- CaMeL, *Defeating Prompt Injections by Design* (arXiv 2503.18813): capabilities on values.
- *Design Patterns for Securing LLM Agents against Prompt Injections* (arXiv 2506.08837).
- Simon Willison, *The lethal trifecta* (June 2025). OWASP Top 10 for Agentic Applications 2026.
- Odersky et al., *Tracking Capabilities for Safer Agents* (arXiv 2603.00991): the full version of this idea, in Scala 3.
- Complementary tools: rule scanners (Semgrep AI rules, agentic-guard) and workflow-graph analyzers (Apsis, arXiv 2611.28469; Agentproof, arXiv 2603.20356).
