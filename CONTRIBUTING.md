# Contributing

## Setup

```
uv sync --all-extras          # installs the dev group by default
uvx pre-commit install       # optional
```

## Checks (all run in CI)

```
uv run ruff check && uv run ruff format --check
uv run mypy && uv run pyright && uv run ty check src examples
uv run pytest --cov
uv run python tests/run_checkers.py   # the mypy / pyright / ty matrix
uv run agentypes-lint
```

## Adding a type-level rule

1. Add a case to `tests/type_cases/`: mark lines that must fail with `# E` (every checker) or `# E[pyright,ty]`, and known gaps with `# HOLE: why`.
2. Run `tests/run_checkers.py` until it prints `ALL MATCH`.
3. Note in `docs/design.md` which checkers enforce it.

## Adding a lint or policy rule

1. Register it in `src/agentypes/rules.py` with its severity, OWASP and CWE mappings. Codes are never reused.
2. Implement it in `src/agentypes/lint/checker.py` (AT) or `src/agentypes/effects.py` (AP).
3. Document it under `## CODE` in `docs/rules.md` (a test fails otherwise) and add a test in `tests/test_lint.py`.
4. Add a line to `CHANGELOG.md` under Unreleased.

## Public API

Everything in `agentypes.__all__` is public and pinned by `tests/test_public_api.py`. Changing it needs a changelog entry and, while 0.x, a minor version bump.

## Style

Code is formatted by ruff and must pass strict mypy and pyright. Prefer plain types that every checker understands over cleverness that only one does.
