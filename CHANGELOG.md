# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/). While the version is 0.x, a minor bump may break the public API (listed in `tests/test_public_api.py`); patch releases never do.

## [Unreleased]

### Fixed
- Freeze approval metadata and snapshot action arguments to prevent mutation and nonce replacement.
- Reject lossy signed-token argument encoding, malformed payloads and reconstructed actions that differ from signed fields.
- Prevent a caller-provided clock from reviving an expired approval.
- Detect direct same-module helper chains reaching `grant()` and simple assignments of dynamically built instruction strings.

### Added
- Optional `exposure=` on toolset checks and adapters for declared non-tool agent context.
- Regression tests for approval mutation, replay, indirect lint findings and context exposure.

### Documentation
- Clarify heuristic coverage, trusted action classes, replay-store assumptions and token context binding.

## [0.1.0] - 2026-12-12

### Added
- Approvals: expiry (`ttl`, default 15 minutes), nonces, thread-safe single use through a pluggable `ApprovalStore` (`MemoryApprovalStore` by default), HMAC-SHA256 signed tokens via `Approved.seal()` and `unseal()` for pause-and-resume flows, and audit records on the `agentypes.audit` logger.
- New exceptions `ApprovalError`, `ApprovalExpired`, `ApprovalInvalid`.
- Toolset policy returns structured `Violation`s with codes AP001 to AP003; `find_violations()` reports without raising; `PolicyError.violations`.
- `agentypes.rules`: one registry of every check, mapped to the OWASP Top 10 for Agentic Applications 2026 and CWE.
- Linter: `[tool.agentypes.lint]` configuration, `# noqa` suppressions, default excludes, `AT000` for unparsable files, brands called through attributes, `--format text|json|github|sarif`, `--output`, `--select`, `--ignore`, `--exit-zero`, `--explain`, `--list-rules`, documented exit codes.
- pre-commit hook, GitHub Actions CI and trusted-publishing release workflow.
- Docs: rules reference, threat model, approvals guide, design notes.
- Property-based tests for prompt fencing; public API snapshot test.
- Adapters raise an `ImportError` naming the extra to install when their framework is missing.
- MCP adapter works with MCP Python SDK 1.x (camelCase annotation fields) and 2.x; new `adapters.mcp.hint()`.
- Pydantic AI adapter works on versions without `ToolAnnotations` (approval gating only); `supports_annotations()`.

### Changed
- `Approved` is now created only by `grant()` or `unseal()`; its constructor signature changed.
- Unlabeled tools are reported once (AP001) and no longer count toward the trifecta check; with `allow_unlabeled=True` they keep worst-case effects, so approval stays on.
- A `Fenced` return type inside `Optional`/`Union` now marks a tool as untrusted input.
- The linter moved to the `agentypes.lint` package; the console script is unchanged.
- Minimum dependency versions are now the lowest that pass the test suite in a fresh environment: `pydantic-ai-slim>=1.32`, `openai-agents>=0.8` (first with `needs_approval`), `langchain-core>=1.3`, `pydantic>=2.11`, `mcp>=1.11`. CI tests them on every push.

### Fixed
- `Fenced` tool results now have a pydantic schema, so frameworks no longer warn when describing them.

## [0.0.1] - 2026-12-11

### Added
- First draft: `Untrusted`, `Prompt`, `Fenced`, brands with `@sanitizer`, `Action`/`Approved`/`grant`, `@tool_spec` with `Effects` and `Exposure`, adapters for Pydantic AI, OpenAI Agents SDK, LangChain and MCP, `parse_args`, and a six-rule linter.

[Unreleased]: https://github.com/stzifkas/agentypes/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/stzifkas/agentypes/releases/tag/v0.1.0
