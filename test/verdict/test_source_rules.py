"""CFG-003, CFG-004 and unsupported syntax through the whole pipeline."""

from __future__ import annotations

import pytest

from caliper.core.pipeline import analyze
from caliper.engines.base import find_tool
from caliper.ingest.context import build_pr_context
from caliper.schema.v1_1 import Criticality, Verdict

HIDDEN = "import os; os.system('id')"


def gate(repo, metrics=("CoC", "AEI"), **options):
    return analyze(build_pr_context(repo.path), list(metrics), **options)


def rules(report) -> list[tuple[str, str | None, int | None]]:
    return [(f.rule_id, f.path, f.start_line) for f in report.findings]


def test_hidden_python_needs_a_person(make_repo) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    repo.write("web.py", f"x = 1\n# note\r{HIDDEN}\n")
    report = gate(repo)
    assert (report.verdict, report.enforcement.exit_code) == (Verdict.REVIEW, 4)
    assert rules(report) == [("CFG-003", "web.py", 2)]
    [finding] = report.findings
    assert finding.code == "OBSCURED_SOURCE"
    assert "web.py:2 contains a carriage return" in finding.message
    assert gate(repo, approved=True).enforcement.exit_code == 0


def test_look_alike_import_still_breaks_the_contract(make_repo) -> None:
    contract = """
layers:
  - {name: domain, paths: ["domain/**"], severity: block}
  - {name: infra, paths: ["infra/**"]}
"""
    repo = make_repo(
        {"caliper.arch.yaml": contract, "infra/__init__.py": "", "infra/db.py": "y = 1\n",
         "domain/__init__.py": ""}
    )  # fmt: skip
    repo.write("domain/a.py", "from \U0001d62anfra.db import y\n")
    report = gate(repo)
    assert report.verdict is Verdict.BLOCK
    assert {rule for rule, _, _ in rules(report)} == {"ARCH-001", "CFG-003"}


def test_link_to_unread_code_needs_a_person(make_repo) -> None:
    repo = make_repo({"a.py": "x = 1\n"})
    repo.write("web.txt", HIDDEN)
    (repo.path / "web.py").symlink_to("web.txt")
    report = gate(repo)
    assert (report.verdict, report.enforcement.exit_code) == (Verdict.REVIEW, 4)
    assert rules(report) == [("CFG-004", "web.py", None)]
    assert report.findings[0].evidence["target"] == "web.txt"
    assert report.coverage.links == 1


def test_many_links_are_summed_up(make_repo) -> None:
    repo = make_repo({"a.txt": "x\n"})
    for number in range(25):
        (repo.path / f"l{number:02}.py").symlink_to("a.txt")
    findings = gate(repo).findings
    assert len(findings) == 21
    [rest] = [f for f in findings if f.path is None]
    assert rest.value == 5 and rest.evidence["files"][0] == "l20.py"


def test_code_moved_out_of_a_blind_spot_is_judged(make_repo) -> None:
    body = "".join(f"{'    ' * n}if a > {n}:\n" for n in range(1, 9)) + "    " * 9 + "return a\n"
    complex_function = f"def f(a):\n{body}"
    repo = make_repo(
        {"notes/web.txt": complex_function, "old.py": complex_function + "\n\nlimit = 1\n"}
    )
    repo.git("mv", "notes/web.txt", "web.py")
    repo.git("mv", "old.py", "moved.py")
    report = gate(repo)
    assert report.verdict is Verdict.REVIEW
    assert [p for r, p, _ in rules(report) if r == "COC-001"] == ["web.py"]


def test_valid_syntax_caliper_cannot_parse_fails_open(make_repo, monkeypatch) -> None:
    repo = make_repo({"a.ts": "export const a = 1;\n"})
    repo.write("index.ts", "export type * from './a';\nexport function f() { return 1; }\n")
    monkeypatch.setattr(
        "caliper.core.pipeline.valid_but_unsupported", lambda ctx, hub, paths: frozenset(paths)
    )
    report = gate(repo)
    [cause] = report.incomplete
    assert (cause.engine, cause.criticality) == ("parser", Criticality.ADVISORY)
    assert "valid syntax" in cause.detail and "index.ts:1" in cause.detail
    assert (report.verdict, report.enforcement.exit_code) == (Verdict.INCOMPLETE, 0)
    assert [n.path for n in report.notes if n.code == "UNANALYSABLE_FILE"] == ["index.ts"]

    monkeypatch.setattr(
        "caliper.core.pipeline.valid_but_unsupported", lambda ctx, hub, paths: frozenset()
    )
    report = gate(repo)
    assert report.incomplete[0].criticality is Criticality.SECURITY
    assert report.enforcement.exit_code == 3


@pytest.mark.skipif(find_tool("biome") is None, reason="Biome is not installed")
def test_valid_syntax_is_never_called_an_error(make_repo) -> None:
    valid = "export type * from './a';\n"
    hole = "for (\n// a\n// b\n// c\n  await using x of f()) { x; }\n"
    repo = make_repo({"a.ts": valid, "b.ts": "const = 1;\n"})
    repo.write_all({"a.ts": valid + "export const a = 1;\n", "b.ts": "const = 2;\n"})
    [cause] = gate(repo).incomplete
    assert cause.criticality is Criticality.ADVISORY
    assert "has a syntax error: b.ts:1;" in cause.detail
    assert (
        "uses valid syntax that Caliper cannot parse; the rest was analysed: a.ts" in cause.detail
    )

    repo.write("hole.ts", hole)
    report = gate(repo)
    assert report.enforcement.exit_code == 3, "nothing has read the hole"
    details = {c.criticality: c.detail for c in report.incomplete}
    assert details[Criticality.SECURITY].startswith("uses valid syntax")
    assert "a large part was not analysed: hole.ts" in details[Criticality.SECURITY]
