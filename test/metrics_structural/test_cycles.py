"""MCD and DEP."""

from __future__ import annotations

import pytest

from caliper.core import scoring
from caliper.schema.v1_1 import MetricStatus

from .conftest import Change, of, run

A = "import b\n\n\ndef a():\n    return b\n"
B = "def b():\n    return 1\n"
B_BACK = "import a\n\n\ndef b():\n    return a\n"

BLOCK_DOMAIN = """
    version: 1
    cycles:
      severity: review
      forbidden:
        - {name: acyclic-domain, paths: ["domain/**"], severity: block}
"""


def test_new_cycle_names_the_import_chain(change: Change) -> None:
    result = run(change({"a.py": A, "b.py": B}, {"b.py": B_BACK}), "MCD")
    [finding] = result.findings
    assert (finding.rule_id, finding.severity) == ("MCD-001", "review")
    assert finding.symbol == "a.py <-> b.py"
    assert (finding.path, finding.start_line) == ("b.py", 1)  # the import that was added
    assert finding.evidence["import_lines"] == [
        {"importer": "b.py", "imported": "a.py", "line": 1, "deferred": False},
        {"importer": "a.py", "imported": "b.py", "line": 1, "deferred": False},
    ]
    assert "b.py:1 imports a.py, a.py:1 imports b.py" in finding.message
    assert result.values["new_cycles"] == 1
    assert result.score == scoring.score_mcd(1)


def test_existing_cycle_is_not_new(change: Change) -> None:
    ctx = change({"a.py": A, "b.py": B_BACK}, {"a.py": A + "\nx = 1\n"})
    result = run(ctx, "MCD")
    assert [f.rule_id for f in result.findings] == ["MCD-002"]
    assert result.values == {
        "cycles": 1,
        "new_cycles": 0,
        "resolved_cycles": 0,
        "modules_in_cycles": 2,
    }


def test_untouched_cycle_counts_but_is_not_reported(change: Change) -> None:
    result = run(change({"a.py": A, "b.py": B_BACK, "c.py": B}, {"c.py": B + "y = 1\n"}), "MCD")
    assert not result.findings
    assert result.score == scoring.score_mcd(1)


def test_growing_a_cycle_is_not_a_new_one(change: Change) -> None:
    ctx = change(
        {"a.py": A, "b.py": B_BACK, "c.py": "x = 1\n"},
        {"b.py": "import c\n" + B_BACK, "c.py": "import a\nx = 1\n"},
    )
    [finding] = run(ctx, "MCD").findings
    assert finding.rule_id == "MCD-002"
    assert finding.message.startswith("existing import cycle grew of 3 modules")


def test_renaming_a_member_keeps_the_cycle_old(change: Change) -> None:
    long_b = B_BACK + "".join(f"\n\ndef f{n}():\n    return {n}\n" for n in range(5))
    ctx = change(
        {"a.py": A, "b.py": long_b},
        {
            "b.py": None,
            "c.py": long_b,
            "a.py": A.replace("b\n", "c\n").replace("return b", "return c"),
        },
    )
    assert ctx.changes["c.py"].status == "renamed"
    result = run(ctx, "MCD")
    assert not of(result, "MCD-001")
    assert result.values["new_cycles"] == 0


def test_type_only_imports_do_not_form_cycles(change: Change) -> None:
    typed = "from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n    import a\n"
    result = run(change({"a.py": A, "b.py": B}, {"b.py": typed + B}), "MCD")
    assert not result.findings
    assert result.score == 5.0


def test_function_level_import_still_forms_a_cycle(change: Change) -> None:
    hidden = "def b():\n    import a\n\n    return a\n"
    [finding] = run(change({"a.py": A, "b.py": B}, {"b.py": hidden}), "MCD").findings
    assert finding.rule_id == "MCD-001"
    assert finding.evidence["import_lines"][0]["deferred"] is True


def test_typescript_cycle(change: Change) -> None:
    base = {
        "src/a.ts": 'import { b } from "./b";\nexport const a = () => b;\n',
        "src/b.ts": "export const b = 1;\n",
    }
    head = {"src/b.ts": 'import { a } from "./a";\nexport const b = () => a;\n'}
    [finding] = run(change(base, head), "MCD").findings
    assert (finding.rule_id, finding.symbol) == ("MCD-001", "src/a.ts <-> src/b.ts")


@pytest.mark.parametrize(
    "contract",
    [BLOCK_DOMAIN, "version: 1\ncycles: {severity: block}\n"],
    ids=["scope", "global"],
)
def test_forbidden_cycle_blocks(change: Change, contract: str) -> None:
    base = {
        "caliper.arch.yaml": contract,
        "domain/a.py": "from domain import b\n",
        "domain/b.py": "x = 1\n",
        "domain/__init__.py": "",
    }
    result = run(change(base, {"domain/b.py": "from domain import a\nx = 1\n"}), "MCD")
    [finding] = result.findings
    assert (finding.rule_id, finding.severity, finding.metric) == ("ARCH-001", "block", "AEI")


def test_module_joining_an_existing_cycle_breaks_a_block_scope(change: Change) -> None:
    base = {
        "caliper.arch.yaml": BLOCK_DOMAIN,
        "a.py": A,
        "b.py": B_BACK,
        "domain/c.py": "x = 1\n",
        "domain/__init__.py": "",
    }
    head = {"b.py": "from domain import c\n" + B_BACK, "domain/c.py": "import a\nx = 1\n"}
    [finding] = run(change(base, head), "MCD").findings
    assert finding.rule_id == "ARCH-001"


def test_old_forbidden_cycle_does_not_block_an_unrelated_change(change: Change) -> None:
    base = {
        "caliper.arch.yaml": BLOCK_DOMAIN,
        "domain/__init__.py": "",
        "domain/a.py": "from domain import b\n",
        "domain/b.py": "from domain import a\n",
    }
    result = run(change(base, {"domain/a.py": "from domain import b\ny = 2\n"}), "MCD")
    assert [f.rule_id for f in result.findings] == ["MCD-002"]


def test_full_scan_lists_existing_cycles(full) -> None:
    ctx = full(
        {
            "caliper.arch.yaml": BLOCK_DOMAIN,
            "a.py": A,
            "b.py": B_BACK,
            "domain/__init__.py": "",
            "domain/a.py": "from domain import b\n",
            "domain/b.py": "from domain import a\n",
        }
    )
    result = run(ctx, "MCD")
    assert sorted((f.rule_id, f.symbol) for f in result.findings) == [
        ("ARCH-001", "domain/a.py <-> domain/b.py"),
        ("MCD-002", "a.py <-> b.py"),
    ]
    assert result.score == scoring.score_mcd(2)


def hub_source(count: int) -> str:
    return "".join(f"import m{n}\n" for n in range(count))


LEAVES = {f"m{n}.py": "x = 1\n" for n in range(18)}


def test_new_hub_is_reported(change: Change) -> None:
    result = run(change({**LEAVES, "hub.py": hub_source(15)}, {"hub.py": hub_source(16)}), "DEP")
    [finding] = result.findings
    assert (finding.rule_id, finding.severity, finding.value, finding.threshold) == (
        "DEP-001",
        "warning",
        16,
        15,
    )
    assert result.values["coupling"] == {"hub.py": {"ce": 16, "ca": 0}}
    assert result.values["hubs"] == {"hub.py": {"ce": 16, "ca": 0}}
    # Averaged over the whole graph, not over the one module that changed.
    assert result.score == scoring.score_dep([16] + [0] * 18, 15) > scoring.score_dep([16], 15)


def test_hub_whose_fan_out_did_not_grow_is_not_reported(change: Change) -> None:
    base = {**LEAVES, "hub.py": hub_source(17)}
    result = run(change(base, {"hub.py": hub_source(17) + "y = 2\n"}), "DEP")
    assert not result.findings
    assert result.values["max_fan_out"] == 17


def test_full_scan_coupling(full) -> None:
    result = run(full({**LEAVES, "hub.py": hub_source(17)}), "DEP")
    assert [f.path for f in result.findings] == ["hub.py"]
    assert result.values["coupling"]["m0.py"] == {"ce": 0, "ca": 1}
    assert result.values["modules"] == 19


def test_no_source_at_all(change: Change) -> None:
    ctx = change({"README.md": "a\n"}, {"README.md": "b\n"})
    for abbr in ("MCD", "DEP"):
        assert run(ctx, abbr).status is MetricStatus.NOT_APPLICABLE


def test_a_cycle_that_only_resolves_now_is_not_new(change: Change) -> None:
    base = {
        "backend/app/a.py": "from app.b import x\ny = 1\n",
        "backend/app/b.py": "from app.a import y\nx = 1\n",
    }
    result = run(change(base, {"backend/app/__init__.py": ""}), "MCD")
    assert not of(result, "MCD-001")
    assert result.values["new_cycles"] == 0
    # A type-only import that becomes a real one does close a cycle.
    base = {
        "a.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from b import x\ny = 1\n",
        "b.py": "from a import y\nx = 1\n",
    }
    result = run(change(base, {"a.py": "from b import x\ny = 1\n"}), "MCD")
    assert len(of(result, "MCD-001")) == 1
