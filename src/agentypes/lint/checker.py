"""The AST checks behind agentypes-lint."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..rules import RULES, Severity
from .config import Config

__all__ = ["Finding", "iter_files", "lint"]

_NOQA = re.compile(r"#\s*noqa(?::\s*(?P<codes>[A-Z]+[0-9]+(?:\s*,\s*[A-Z]+[0-9]+)*))?", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    col: int
    code: str
    severity: Severity
    message: str

    @property
    def name(self) -> str:
        return RULES[self.code].name

    def __str__(self) -> str:
        return f"{self.path}:{self.line}:{self.col}: {self.code} [{self.severity}] {self.message}"


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    return None


def _decorator_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    return {n for d in fn.decorator_list if (n := _name(d))}


def _is_dynamic_text(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


_Function = ast.FunctionDef | ast.AsyncFunctionDef


def _scope_nodes(root: ast.AST) -> Iterator[ast.AST]:
    pending = list(reversed(list(ast.iter_child_nodes(root))))
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        pending.extend(reversed(list(ast.iter_child_nodes(node))))


def _dynamic_names(root: ast.AST, inherited: set[str]) -> set[str]:
    names = set(inherited)
    assignments: list[tuple[str, ast.expr]] = []
    for node in _scope_nodes(root):
        if isinstance(node, ast.Assign):
            assignments.extend((t.id, node.value) for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            assignments.append((node.target.id, node.value))
        elif (
            isinstance(node, ast.AugAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.op, (ast.Add, ast.Mod))
        ):
            names.add(node.target.id)
    while True:
        added = {name for name, value in assignments if _dynamic_expression(value, names)} - names
        if not added:
            return names
        names.update(added)


def _dynamic_expression(node: ast.AST, names: set[str]) -> bool:
    return _is_dynamic_text(node) or (isinstance(node, ast.Name) and node.id in names)


def _grant_helpers(tree: ast.Module) -> set[str]:
    functions: dict[str, _Function] = {}
    duplicates: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.name in functions:
                duplicates.add(stmt.name)
            functions[stmt.name] = stmt
    calls = {
        name: {n.func.id for n in _scope_nodes(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        | {"grant" for n in _scope_nodes(fn) if isinstance(n, ast.Call) and _name(n.func) == "grant"}
        for name, fn in functions.items()
        if name not in duplicates
    }
    reachable = {"grant"}
    while True:
        added = {name for name, callees in calls.items() if callees & reachable} - reachable
        if not added:
            return reachable - {"grant"}
        reachable.update(added)


def collect_brands(trees: Iterable[ast.Module]) -> set[str]:
    brands: set[str] = set()
    for tree in trees:
        for node in ast.walk(tree):
            targets: Sequence[ast.expr]
            value: ast.expr | None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign):
                targets, value = [node.target], node.value
            else:
                continue
            if isinstance(value, ast.Call) and _name(value.func) == "NewType":
                brands |= {t.id for t in targets if isinstance(t, ast.Name)}
    return brands


def _suppressions(source: str) -> dict[int, set[str] | None]:
    """line -> codes suppressed there (None means every code, bare ``# noqa``)."""
    out: dict[int, set[str] | None] = {}
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, SyntaxError):
        return out
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        m = _NOQA.search(tok.string)
        if not m:
            continue
        line = tok.start[0]
        if m.group("codes") is None:
            out[line] = None
        elif out.get(line, set()) is not None:
            codes = {c.strip().upper() for c in m.group("codes").split(",")}
            out[line] = (out.get(line) or set()) | codes
    return out


class _Checker(ast.NodeVisitor):
    def __init__(self, path: str, brands: set[str], cfg: Config, tree: ast.Module) -> None:
        self.path, self.brands, self.cfg = path, brands, cfg
        self.findings: list[Finding] = []
        self.fn_stack: list[set[str]] = []
        self.dynamic_stack = [_dynamic_names(tree, set())]
        self.grant_helpers = _grant_helpers(tree)

    def add(self, node: ast.AST, code: str, message: str) -> None:
        if self.cfg.enabled(code):
            line = getattr(node, "lineno", 1)
            col = getattr(node, "col_offset", 0) + 1
            self.findings.append(Finding(self.path, line, col, code, self.cfg.severity_of(code), message))

    def _visit_fn(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        decos = _decorator_names(node)
        if decos & self.cfg.tool_decorators and "tool_spec" not in decos:
            self.add(node, "AT004", f"tool '{node.name}' has no @tool_spec; its effects and approval are undeclared")
        self.fn_stack.append(decos)
        self.dynamic_stack.append(_dynamic_names(node, self.dynamic_stack[-1]))
        self.generic_visit(node)
        self.dynamic_stack.pop()
        self.fn_stack.pop()

    visit_FunctionDef = _visit_fn
    visit_AsyncFunctionDef = _visit_fn

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if any(_name(b) == "BaseModel" for b in node.bases):
            for stmt in node.body:
                if isinstance(stmt, ast.AnnAssign):
                    names = {n.id for n in ast.walk(stmt.annotation) if isinstance(n, ast.Name)}
                    names |= {n.attr for n in ast.walk(stmt.annotation) if isinstance(n, ast.Attribute)}
                    for b in sorted(names & self.brands):
                        self.add(
                            stmt,
                            "AT005",
                            f"brand '{b}' as a model field: validating input (e.g. model output) would mint it",
                        )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        callee = _name(node.func)
        in_sanitizer = any(d & self.cfg.sanitizer_decorators for d in self.fn_stack)
        in_tool = any(d & (self.cfg.tool_decorators | {"tool_spec"}) for d in self.fn_stack)
        if callee in self.brands and isinstance(node.func, (ast.Name, ast.Attribute)) and not in_sanitizer:
            self.add(node, "AT001", f"'{callee}(...)' mints a brand outside a @sanitizer function")
        if callee == "grant" and in_tool:
            self.add(node, "AT002", "grant() inside a model-callable tool lets the model approve itself")
        elif in_tool and isinstance(node.func, ast.Name) and callee in self.grant_helpers:
            self.add(node, "AT002", f"{callee}() reaches grant() from a model-callable tool")
        if callee == "Prompt" and isinstance(node.func, (ast.Name, ast.Attribute)) and node.args:
            first = node.args[0]
            if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
                self.add(node, "AT003", "Prompt(...) needs a string literal; use Prompt.compose(...) for runtime data")
        for kw in node.keywords:
            if kw.arg in self.cfg.prompt_kwargs and _dynamic_expression(kw.value, self.dynamic_stack[-1]):
                self.add(
                    kw.value,
                    "AT003",
                    f"'{kw.arg}=' is built from runtime text; use Prompt.compose(...) so data is fenced",
                )
        if isinstance(node.func, ast.Attribute) and node.func.attr == "unsafe_text":
            self.add(node, "AT006", "unsafe_text() exit: check the reason and the destination")
        self.generic_visit(node)


def iter_files(paths: Iterable[str | Path], cfg: Config) -> Iterator[Path]:
    seen: set[Path] = set()
    for p in map(Path, paths):
        if p.is_dir():
            candidates: Iterable[Path] = (f for f in sorted(p.rglob("*.py")) if not cfg.is_excluded(f.relative_to(p)))
        elif p.suffix in (".py", ".pyi") and p.exists():
            candidates = [p]
        else:
            continue
        for f in candidates:
            key = f.resolve()
            if key not in seen:
                seen.add(key)
                yield f


def lint(paths: Iterable[str | Path], cfg: Config | None = None) -> list[Finding]:
    cfg = cfg or Config()
    parsed: list[tuple[Path, str, ast.Module]] = []
    findings: list[Finding] = []
    for f in iter_files(paths, cfg):
        try:
            source = f.read_text(encoding="utf-8")
            parsed.append((f, source, ast.parse(source, filename=str(f))))
        except (SyntaxError, UnicodeDecodeError, ValueError) as e:
            line = getattr(e, "lineno", None) or 1
            findings.append(Finding(str(f), line, 1, "AT000", "error", f"could not parse: {e}"))
    brands = collect_brands(t for _, _, t in parsed) | set(cfg.brands)
    for f, source, tree in parsed:
        checker = _Checker(str(f), brands, cfg, tree)
        checker.visit(tree)
        noqa = _suppressions(source)
        for finding in checker.findings:
            if finding.line in noqa:
                codes = noqa[finding.line]
                if codes is None or finding.code in codes:
                    continue
            findings.append(finding)
    return sorted(findings, key=lambda x: (x.path, x.line, x.col, x.code))
