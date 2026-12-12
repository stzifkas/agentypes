"""Output formats: text, json, github (Actions annotations), sarif (2.1.0)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from ..rules import DOCS_URL, RULES
from .checker import Finding

__all__ = ["FORMATS", "Format", "render"]

Format = Literal["text", "json", "github", "sarif"]
FORMATS: tuple[Format, ...] = ("text", "json", "github", "sarif")


def render(findings: Sequence[Finding], fmt: Format, *, root: Path, version: str) -> str:
    if fmt == "text":
        return _text(findings)
    if fmt == "json":
        return json.dumps([_as_dict(f, root) for f in findings], indent=2)
    if fmt == "github":
        return _github(findings, root)
    return json.dumps(_sarif(findings, root, version), indent=2)


def _rel(path: str, root: Path) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def _text(findings: Sequence[Finding]) -> str:
    lines = [str(f) for f in findings]
    errors = sum(f.severity == "error" for f in findings)
    lines.append(
        f"{len(findings)} finding{'s' if len(findings) != 1 else ''}, {errors} error{'s' if errors != 1 else ''}"
    )
    return "\n".join(lines)


def _as_dict(f: Finding, root: Path) -> dict[str, Any]:
    rule = RULES[f.code]
    return {
        "code": f.code,
        "name": rule.name,
        "severity": f.severity,
        "message": f.message,
        "path": _rel(f.path, root),
        "line": f.line,
        "column": f.col,
        "owasp": list(rule.owasp),
        "cwe": [f"CWE-{c}" for c in rule.cwe],
        "help_uri": rule.help_uri,
    }


def _github(findings: Sequence[Finding], root: Path) -> str:
    level = {"error": "error", "warning": "warning", "note": "notice"}
    out: list[str] = []
    for f in findings:
        msg = f.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        out.append(
            f"::{level[f.severity]} file={_rel(f.path, root)},line={f.line},col={f.col},"
            f"title={f.code} {RULES[f.code].name}::{msg}"
        )
    return "\n".join(out)


def _sarif(findings: Sequence[Finding], root: Path, version: str) -> dict[str, Any]:
    codes = sorted(RULES)
    index = {c: i for i, c in enumerate(codes)}
    rules: list[dict[str, Any]] = []
    for code in codes:
        r = RULES[code]
        props: dict[str, Any] = {"tags": r.tags}
        if r.security_severity is not None:
            props["security-severity"] = f"{r.security_severity:.1f}"
        rules.append(
            {
                "id": r.code,
                "name": r.name,
                "shortDescription": {"text": r.summary},
                "fullDescription": {"text": r.summary},
                "helpUri": r.help_uri,
                "help": {"text": f"{r.summary} See {r.help_uri}"},
                "defaultConfiguration": {"level": r.severity},
                "properties": props,
            }
        )
    results: list[dict[str, Any]] = [
        {
            "ruleId": f.code,
            "ruleIndex": index[f.code],
            "level": f.severity,
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _rel(f.path, root), "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": f.line, "startColumn": f.col},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentypes-lint",
                        "version": version,
                        "informationUri": DOCS_URL.rsplit("/blob/", 1)[0],
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"uri": root.resolve().as_uri() + "/"}},
                "invocations": [{"executionSuccessful": True}],
                "results": results,
            }
        ],
    }
