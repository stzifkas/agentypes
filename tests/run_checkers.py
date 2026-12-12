"""Run mypy, pyright and ty over tests/type_cases and compare with the markers:

  # E              error expected from every checker
  # E[a,b]         error expected only from the named checkers
  # HOLE: ...      known gap: no checker is expected to flag it (reported)
  (no marker)      must be clean

Exit 1 on any mismatch.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

CASES = Path(__file__).parent / "type_cases"
CHECKERS = ("mypy", "pyright", "ty")


def expected() -> dict[tuple[str, int], set[str]]:
    out: dict[tuple[str, int], set[str]] = {}
    for f in sorted(CASES.glob("*.py")):
        for i, line in enumerate(f.read_text().splitlines(), 1):
            m = re.search(r"#\s*E(?:\[([a-z,]+)\])?\s*$", line)
            if m:
                out[(f.name, i)] = set(m.group(1).split(",")) if m.group(1) else set(CHECKERS)
    return out


def holes() -> list[tuple[str, int, str]]:
    return [
        (f.name, i, line.split("# HOLE:")[1].strip())
        for f in sorted(CASES.glob("*.py"))
        for i, line in enumerate(f.read_text().splitlines(), 1)
        if "# HOLE:" in line
    ]


def run(cmd: list[str]) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, cwd=CASES).stdout


def errors_mypy() -> set[tuple[str, int]]:
    txt = run([sys.executable, "-m", "mypy", "--strict", "--no-error-summary", "."])
    return {(Path(m[0]).name, int(m[1])) for m in re.findall(r"^(.+?\.py):(\d+): error", txt, re.M)}


def errors_pyright() -> set[tuple[str, int]]:
    data = json.loads(run(["pyright", "--outputjson", "."]) or "{}")
    return {
        (Path(d["file"]).name, d["range"]["start"]["line"] + 1)
        for d in data.get("generalDiagnostics", [])
        if d["severity"] == "error"
    }


def errors_ty() -> set[tuple[str, int]]:
    txt = run(["ty", "check", "--python", sys.executable, "--output-format", "concise", "."])
    return {(Path(m[0]).name, int(m[1])) for m in re.findall(r"^(.+?\.py):(\d+):\d+: error", txt, re.M)}


def main() -> int:
    exp = expected()
    got = {"mypy": errors_mypy(), "pyright": errors_pyright(), "ty": errors_ty()}
    ok = True
    print(f"{'case':<32}{'mypy':>8}{'pyright':>9}{'ty':>8}")
    rows = sorted(set(exp) | set().union(*got.values()))
    for key in rows:
        cells = []
        for c in CHECKERS:
            want, have = c in exp.get(key, set()), key in got[c]
            if want and have:
                cells.append("caught")
            elif not want and not have:
                cells.append("-")
            else:
                cells.append("MISSED" if want else "EXTRA")
                ok = False
        print(f"{key[0] + ':' + str(key[1]):<32}{cells[0]:>8}{cells[1]:>9}{cells[2]:>8}")
    for name, line, why in holes():
        print(f"known hole {name}:{line} -> {why}")
    print("ALL MATCH" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
