"""Configuration from ``[tool.agentypes.lint]`` in pyproject.toml.

Example::

    [tool.agentypes.lint]
    select = ["AT"]                 # codes or prefixes, default: all AT rules
    ignore = ["AT006"]
    extend-exclude = ["migrations"]
    severity = { AT004 = "error" }
    brands = ["CustomerEmail"]      # brands declared outside the linted paths
    sanitizer-decorators = ["validator"]
    tool-decorators = ["my_tool"]
    prompt-kwargs = ["preamble"]
"""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from ..rules import RULES, Severity

__all__ = ["DEFAULT_EXCLUDE", "Config", "ConfigError", "find_pyproject", "load_config"]

DEFAULT_EXCLUDE: tuple[str, ...] = (
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    ".env",
    "env",
    ".tox",
    ".nox",
    ".eggs",
    "build",
    "dist",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
)
_KEYS = {
    "select",
    "ignore",
    "exclude",
    "extend-exclude",
    "severity",
    "brands",
    "sanitizer-decorators",
    "tool-decorators",
    "prompt-kwargs",
}
_SEVERITIES = {"error", "warning", "note"}


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    root: Path = field(default_factory=Path.cwd)
    select: tuple[str, ...] = ("AT",)
    ignore: tuple[str, ...] = ()
    exclude: tuple[str, ...] = DEFAULT_EXCLUDE
    extend_exclude: tuple[str, ...] = ()
    severity: dict[str, Severity] = field(default_factory=dict[str, Severity])
    brands: frozenset[str] = frozenset()
    sanitizer_decorators: frozenset[str] = frozenset({"sanitizer"})
    tool_decorators: frozenset[str] = frozenset({"tool", "tool_plain", "function_tool"})
    prompt_kwargs: frozenset[str] = frozenset({"instructions", "system_prompt", "system"})

    def enabled(self, code: str) -> bool:
        if code == "AT000":
            return True
        return any(code.startswith(s) for s in self.select) and not any(code.startswith(i) for i in self.ignore)

    def severity_of(self, code: str) -> Severity:
        return self.severity.get(code, RULES[code].severity)

    def is_excluded(self, rel: Path) -> bool:
        """``rel`` is relative to the directory being walked."""
        patterns = (*self.exclude, *self.extend_exclude)
        posix = rel.as_posix()
        return any(fnmatch.fnmatch(posix, p) or fnmatch.fnmatch(posix, p.rstrip("/") + "/*") for p in patterns) or any(
            fnmatch.fnmatch(part, p) for part in rel.parts for p in patterns
        )


def find_pyproject(start: Path) -> Path | None:
    for d in (start.resolve(), *start.resolve().parents):
        candidate = d / "pyproject.toml"
        if candidate.is_file():
            return candidate
    return None


def load_config(path: Path | None = None, *, start: Path | None = None) -> Config:
    pyproject = path or find_pyproject(start or Path.cwd())
    if pyproject is None:
        return Config()
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{pyproject}: {e}") from e
    raw = data.get("tool", {}).get("agentypes", {}).get("lint", {})
    return _from_table(raw, pyproject.parent, source=str(pyproject))


def _from_table(raw: dict[str, Any], root: Path, *, source: str) -> Config:
    unknown = set(raw) - _KEYS
    if unknown:
        raise ConfigError(f"{source}: unknown [tool.agentypes.lint] keys: {', '.join(sorted(unknown))}")
    cfg = Config(root=root)
    if "select" in raw:
        cfg.select = _codes(raw["select"], source, "select")
    if "ignore" in raw:
        cfg.ignore = _codes(raw["ignore"], source, "ignore")
    if "exclude" in raw:
        cfg.exclude = tuple(_strs(raw["exclude"], source, "exclude"))
    if "extend-exclude" in raw:
        cfg.extend_exclude = tuple(_strs(raw["extend-exclude"], source, "extend-exclude"))
    if "severity" in raw:
        sev: object = raw["severity"]
        if not isinstance(sev, dict):
            raise ConfigError(f"{source}: severity must be a table")
        table = cast("dict[str, object]", sev)
        for code, level in table.items():
            if code not in RULES or level not in _SEVERITIES:
                raise ConfigError(f"{source}: bad severity entry {code} = {level!r}")
        cfg.severity = cast("dict[str, Severity]", dict(table))
    if "brands" in raw:
        cfg.brands = frozenset(_strs(raw["brands"], source, "brands"))
    if "sanitizer-decorators" in raw:
        cfg.sanitizer_decorators |= frozenset(_strs(raw["sanitizer-decorators"], source, "sanitizer-decorators"))
    if "tool-decorators" in raw:
        cfg.tool_decorators |= frozenset(_strs(raw["tool-decorators"], source, "tool-decorators"))
    if "prompt-kwargs" in raw:
        cfg.prompt_kwargs |= frozenset(_strs(raw["prompt-kwargs"], source, "prompt-kwargs"))
    return cfg


def _strs(value: object, source: str, key: str) -> list[str]:
    items = cast("list[object]", value) if isinstance(value, list) else None
    if items is None or not all(isinstance(v, str) for v in items):
        raise ConfigError(f"{source}: {key} must be a list of strings")
    return [str(v) for v in items]


def _codes(value: object, source: str, key: str) -> tuple[str, ...]:
    items = _strs(value, source, key)
    for item in items:
        if not any(code.startswith(item) for code in RULES):
            raise ConfigError(f"{source}: {key}: {item!r} matches no rule")
    return tuple(items)
