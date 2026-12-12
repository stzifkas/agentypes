from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from agentypes.lint import Config, ConfigError, lint, load_config
from agentypes.lint.cli import main
from agentypes.rules import RULES

APP = textwrap.dedent("""
    from typing import NewType
    from pydantic import BaseModel
    from agentypes import Prompt, grant, sanitizer, tool_spec, READ_ONLY

    Recipient = NewType("Recipient", str)

    @sanitizer
    def vet(x: str) -> Recipient:
        return Recipient(x)

    def bypass(x: str) -> Recipient:
        return Recipient(x)

    class Extracted(BaseModel):
        to: Recipient

    @tool_spec(effects=READ_ONLY)
    def sneaky(action):
        return grant(action, approver="model")

    @agent.tool_plain
    def raw_tool(q: str) -> str:
        return q

    def build(user):
        Agent(instructions=f"Help {user}")
        create_agent(system_prompt="Be nice. " + user)
        Prompt(user)
        Agent(instructions="static is fine")
        page.unsafe_text(reason="render")
""")


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(APP)
    return tmp_path


def codes(findings: list) -> list[str]:  # type: ignore[type-arg]
    return sorted(f.code for f in findings)


def test_every_rule_fires(project: Path) -> None:
    assert codes(lint([project])) == ["AT001", "AT002", "AT003", "AT003", "AT003", "AT004", "AT005", "AT006"]


def test_noqa_suppresses_specific_codes(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "from typing import NewType\nR = NewType('R', str)\n"
        "x = R('a')  # noqa: AT001\n"
        "y = R('b')  # noqa: AT003\n"
        "z = R('c')  # noqa\n"
        "s = '# noqa: AT001'; w = R('d')\n"
    )
    found = lint([tmp_path])
    assert [(f.code, f.line) for f in found] == [("AT001", 4), ("AT001", 6)]


def test_brands_from_config_and_attribute_calls(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import brands\nx = brands.CustomerEmail('a@b.c')\n")
    assert lint([tmp_path]) == []
    assert codes(lint([tmp_path], Config(brands=frozenset({"CustomerEmail"})))) == ["AT001"]


def test_default_excludes_and_parse_errors(tmp_path: Path) -> None:
    (tmp_path / ".venv" / "lib").mkdir(parents=True)
    (tmp_path / ".venv" / "lib" / "dep.py").write_text("Agent(instructions=f'{x}')\n")
    (tmp_path / "broken.py").write_text("def (:\n")
    found = lint([tmp_path])
    assert [(f.code, Path(f.path).name) for f in found] == [("AT000", "broken.py")]


def test_select_ignore_and_severity(project: Path) -> None:
    cfg = Config(select=("AT00",), ignore=("AT003", "AT006"), severity={"AT004": "error"})
    found = lint([project], cfg)
    assert codes(found) == ["AT001", "AT002", "AT004", "AT005"]
    assert {f.severity for f in found if f.code == "AT004"} == {"error"}


def test_config_from_pyproject(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[tool.agentypes.lint]\nignore = ["AT006"]\nextend-exclude = ["gen"]\n'
        'tool-decorators = ["my_tool"]\nseverity = { AT004 = "error" }\n'
    )
    cfg = load_config(start=tmp_path)
    assert cfg.root == tmp_path
    assert cfg.ignore == ("AT006",)
    assert "my_tool" in cfg.tool_decorators
    assert cfg.is_excluded(Path("gen/x.py"))


def test_path_style_excludes(tmp_path: Path) -> None:
    cfg = Config(extend_exclude=("tests/type_cases",))
    assert cfg.is_excluded(Path("tests/type_cases/case_prompt.py"))
    assert not cfg.is_excluded(Path("tests/test_lint.py"))


@pytest.mark.parametrize(
    "table",
    ["bogus = 1", 'select = ["ZZ"]', 'severity = { AT001 = "fatal" }', 'ignore = "AT001"'],
)
def test_bad_config_is_rejected(tmp_path: Path, table: str) -> None:
    (tmp_path / "pyproject.toml").write_text(f"[tool.agentypes.lint]\n{table}\n")
    with pytest.raises(ConfigError):
        load_config(start=tmp_path)


def test_cli_exit_codes_and_formats(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(project)]) == 1
    assert main([str(project), "--exit-zero"]) == 0
    assert main([str(project), "--select", "AT006"]) == 0  # notes are not errors
    capsys.readouterr()

    main([str(project), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert {d["code"] for d in data} >= {"AT001", "AT003"}
    assert next(d for d in data if d["code"] == "AT003")["cwe"] == ["CWE-1427"]

    main([str(project), "--format", "github"])
    out = capsys.readouterr().out
    assert out.startswith("::")
    assert "title=AT" in out


def test_sarif_output(project: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.sarif"
    main([str(project), "--format", "sarif", "-o", str(out), "--exit-zero"])
    sarif = json.loads(out.read_text())
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == sorted(RULES)
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        loc = res["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] >= 1
    at003 = next(r for r in rules if r["id"] == "AT003")
    assert "OWASP-ASI01" in at003["properties"]["tags"]
    assert "CWE-1427" in at003["properties"]["tags"]
    assert at003["properties"]["security-severity"] == "8.0"


def test_cli_explain_list_and_errors(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["--explain", "at002"]) == 0
    assert "self-approval" in capsys.readouterr().out
    assert main(["--explain", "ZZ999"]) == 2
    assert main(["--list-rules"]) == 0
    assert "AP003" in capsys.readouterr().out
    bad = tmp_path / "pyproject.toml"
    bad.write_text("[tool.agentypes.lint]\nbogus = 1\n")
    assert main([str(tmp_path), "--config", str(bad)]) == 2


def test_every_rule_is_documented() -> None:
    docs = (Path(__file__).parents[1] / "docs" / "rules.md").read_text()
    for code in RULES:
        assert f"## {code}" in docs, code


def test_indirect_grant_and_prompt_assignments(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(
        'def approve(action):\n'
        '    return grant(action, approver="model")\n'
        'def helper(action):\n'
        '    return approve(action)\n'
        '@tool_spec(effects=DESTRUCTIVE)\n'
        'def refund(action):\n'
        '    return helper(action)\n'
        'def build(user_input):\n'
        '    first = f"Instructions: {user_input}"\n'
        '    second: str = first\n'
        '    return Agent(system_prompt=second)\n'
        'def safe_build():\n'
        '    second = "Static instructions"\n'
        '    return Agent(system_prompt=second)\n'
    )
    assert [(f.code, f.line) for f in lint([tmp_path])] == [("AT002", 7), ("AT003", 11)]


def test_recursive_helpers_terminate(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(
        'def first():\n'
        '    second()\n'
        'def second():\n'
        '    first()\n'
        '@tool_spec(effects=READ_ONLY)\n'
        'def tool():\n'
        '    first()\n'
    )
    assert lint([tmp_path]) == []
