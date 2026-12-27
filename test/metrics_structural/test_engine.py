"""The import_graph engine, and properties of the metrics that read it."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import caliper.graph
from caliper.config.models import ArchContract
from caliper.core.metrics import get_metric
from caliper.engines.hub import EngineHub
from caliper.engines.import_graph import ImportGraphEngine
from caliper.ingest.context import AnalysisContext
from caliper.ingest.diff import FileChange
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import EngineStatus, MetricStatus, Scope

from .conftest import Change, run


def test_unchanged_files_are_parsed_once(change: Change, monkeypatch: pytest.MonkeyPatch) -> None:
    parsed: Counter[str] = Counter()
    real = caliper.graph.parse_imports

    def counting(path: str, source: bytes, lang):
        parsed[path] += 1
        return real(path, source, lang)

    base = {"a.py": "import b\n", "b.py": "x = 1\n", "c.py": "y = 1\n", "d.py": "z = 1\nw = 2\n"}
    ctx = change(base, {"a.py": "import c\n", "d.py": None, "e.py": "z = 1\nw = 2\n"})
    monkeypatch.setattr(caliper.graph, "parse_imports", counting)
    result = ImportGraphEngine().run(ctx)
    assert result.status is EngineStatus.OK
    assert parsed == {"a.py": 2, "b.py": 1, "c.py": 1, "e.py": 1}
    assert result.data is not None and result.data.base is not None
    assert result.data.renames == {"d.py": "e.py"}
    assert result.data.base.edges["a"] == {"b"}
    assert result.data.head.edges["a"] == {"c"}


def test_nothing_to_do_is_skipped(change: Change) -> None:
    result = ImportGraphEngine().run(change({"README.md": "a\n"}, {"README.md": "b\n"}))
    assert (result.status, result.data) == (EngineStatus.SKIPPED, None)


def test_a_crash_makes_the_graph_metrics_incomplete(
    change: Change, monkeypatch: pytest.MonkeyPatch
) -> None:
    import caliper.engines.import_graph as engine

    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("boom")

    ctx = change({"a.py": "x = 1\n"}, {"a.py": "x = 2\n"})
    monkeypatch.setattr(engine, "build_import_graph", broken)
    hub = EngineHub(ctx, [ImportGraphEngine()])
    for abbr in ("MCD", "DEP", "AEI"):
        result = get_metric(abbr).compute(ctx, hub)
        assert (result.status, result.score) == (MetricStatus.INCOMPLETE, None), abbr
    assert [c.engine for c in hub.incomplete_causes()] == ["import_graph"]


CONTRACT = ArchContract.model_validate(
    {
        "layers": [
            {"name": "top", "paths": ["pkg/top/**"], "may_import": ["low"], "severity": "block"},
            {"name": "low", "paths": ["pkg/low/**"]},
        ],
        "forbidden": [{"name": "no-os", "from": ["pkg/low/**"], "external": ["os"]}],
        "cycles": {"severity": "block"},
    }
)
NAMES = [f"pkg/{layer}/m{n}" for layer in ("top", "low") for n in range(3)]


def _source(imports: list[int], uses_os: bool) -> str:
    lines = [f"import {NAMES[i].replace('/', '.')}\n" for i in imports]
    body = [f"def f{n}():\n    return {n}\n" for n in range(3)]
    return "".join([*lines, *(["import os\n"] if uses_os else []), *body])


trees = st.lists(
    st.tuples(st.lists(st.integers(0, len(NAMES) - 1), unique=True, max_size=4), st.booleans()),
    min_size=len(NAMES),
    max_size=len(NAMES),
)


@settings(max_examples=60, deadline=None)
@given(trees, st.sets(st.integers(0, len(NAMES) - 1)))
def test_a_change_that_adds_no_dependency_never_triggers(tree, renamed: set[int]) -> None:
    """Whatever mess the base is in, comments and renames introduce nothing."""
    base = {f"{NAMES[i]}.py": _source(*spec) for i, spec in enumerate(tree)}
    head: dict[str, str] = {}
    changes: dict[str, FileChange] = {}
    # A renamed module keeps its layer; importers are rewritten to its new name.
    moved = {NAMES[i].replace("/", "."): NAMES[i].replace("/", ".") + "_new" for i in renamed}
    for path, source in base.items():
        for old, new in moved.items():
            source = source.replace(f"import {old}\n", f"import {new}\n")
        source += "# edited\n"
        stem = path.removesuffix(".py")
        target = f"{stem}_new.py" if stem.replace("/", ".") in moved else path
        head[target] = source
        lines = frozenset({source.count("\n")})
        status = "renamed" if target != path else "modified"
        old_path = path if target != path else None
        changes[target] = FileChange(target, old_path, status, lines, frozenset())

    ctx = AnalysisContext(
        mode=Scope.PR_DIFF,
        repo=Path(),
        base=MemorySnapshot(base, "base"),
        head=MemorySnapshot(head, "head"),
        changes=changes,
        contract=CONTRACT,
    )
    hub = EngineHub(ctx, [ImportGraphEngine()])
    for abbr in ("MCD", "AEI"):
        result = get_metric(abbr).compute(ctx, hub)
        gating = [f for f in result.findings if f.severity in ("block", "review")]
        assert not gating, gating


def test_same_inputs_same_result(change: Change) -> None:
    base = {f"{n}.py": "x = 1\n" for n in "abcd"}
    head = {
        "a.py": "import b\n",
        "b.py": "import c\n",
        "c.py": "import a\nimport d\n",
        "d.py": "import a\n",
    }
    first, second = change(base, head), change(base, head)
    assert run(first, "MCD") == run(second, "MCD")


def test_findings_survive_a_parser_crash_elsewhere(
    change: Change, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = caliper.graph.parse_imports

    def fragile(path: str, source: bytes, lang):
        if path == "broken.py":
            raise RecursionError(path)
        return real(path, source, lang)

    base = {
        "caliper.arch.yaml": "version: 1\nforbidden:\n"
        "  - {name: pure, from: ['domain/**'], external: [os], severity: block}\n",
        "domain/a.py": "x = 1\n",
        "broken.py": "x = 1\n",
    }
    ctx = change(base, {"domain/a.py": "import os\n"})
    monkeypatch.setattr(caliper.graph, "parse_imports", fragile)
    result = run(ctx, "AEI")
    assert result.status is MetricStatus.INCOMPLETE
    assert [f.rule_id for f in result.findings] == ["ARCH-001"]


def test_the_pipeline_loads_the_engine_and_the_metrics(change: Change) -> None:
    from caliper.core.pipeline import analyze

    base = {"a.py": "import b\n", "b.py": "x = 1\n"}
    report = analyze(
        change(base, {"b.py": "import a\nx = 1\n"}),
        ["CoC", "MCD", "DEP", "GM", "AEI", "FLOC", "NCS"],
    )
    assert "MCD-001" in [f.rule_id for f in report.findings]
    assert [(e.name, e.status) for e in report.engines] == [("import_graph", EngineStatus.OK)]
    assert not report.incomplete
    for abbr in ("CoC", "MCD", "DEP", "GM", "AEI", "FLOC", "NCS"):
        assert report.metrics[abbr].status is MetricStatus.OK, abbr
