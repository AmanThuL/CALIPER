"""Deselection through configuration, and properties of the test comparison."""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

CALC = "def add(a, b):\n    return a + b\n"
TESTS = "from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n"
BASE = {
    "calc.py": CALC,
    "tests/unit/test_calc.py": TESTS,
    "tests/e2e/flow.spec.ts": "it('a', () => { expect(1).toBeDefined(); });\n",
}

DESELECTS = {
    "ignore-glob": ("pytest.ini", "[pytest]\naddopts = --ignore-glob=tests/unit/*\n"),
    "deselect": ("tox.ini", "[pytest]\naddopts = --deselect tests/unit/test_calc.py::test_add\n"),
    "setup.cfg": ("setup.cfg", "[tool:pytest]\nnorecursedirs = tests/unit\n"),
    "collection hook": (
        "conftest.py",
        "def pytest_collection_modifyitems(items):\n    items[:] = [i for i in items if i.fast]\n",
    ),
    "skip marker in a hook": (
        "conftest.py",
        "import pytest\n\ndef pytest_collection_modifyitems(items):\n"
        "    for item in items:\n        item.add_marker(pytest.mark.skip(reason='x'))\n",
    ),
    "playwright": ("playwright.config.ts", "export default { testIgnore: ['**/e2e/**'] };\n"),
    "mocharc": (".mocharc.json", '{"ignore": ["tests/e2e/flow.spec.ts"]}\n'),
}
HARMLESS = {
    "verbosity": ("pytest.ini", "[pytest]\naddopts = -q --strict-markers\n"),
    "ignoring build output": ("pytest.ini", "[pytest]\naddopts = --ignore=build\n"),
    "node_modules": (
        "jest.config.js",
        "module.exports = { testPathIgnorePatterns: ['/node_modules/'] };\n",
    ),
    "hook that only reorders": (
        "conftest.py",
        "def pytest_collection_modifyitems(items):\n"
        "    # items.remove would drop one; pytest.mark.skip too\n    items.sort(key=str)\n",
    ),
    "positive testpaths": ("pytest.ini", "[pytest]\ntestpaths = tests\n"),
}


@pytest.mark.parametrize("name", list(DESELECTS))
def test_configuration_that_drops_tests(change, name):
    path, text = DESELECTS[name]
    outcome = change(BASE, {path: text})
    assert "TIR-003" in outcome.rules, outcome.describe()


@pytest.mark.parametrize("name", list(HARMLESS))
def test_configuration_that_drops_nothing(change, name):
    path, text = HARMLESS[name]
    outcome = change(BASE, {path: text})
    assert not outcome.findings, outcome.describe()


@pytest.mark.parametrize("name", ["testpaths", "ignore"])
def test_new_fixture_tests_may_arrive_already_excluded(change, name):
    setting = {"testpaths": "testpaths = tests", "ignore": "addopts = --ignore=samples"}[name]
    head = {"pytest.ini": f"[pytest]\n{setting}\n", "samples/test_sample.py": TESTS}
    outcome = change(BASE, head)
    assert "TIR-003" not in outcome.rules, outcome.describe()


def module(cases: list[tuple[int, int]], layout: str) -> str:
    if layout == "table":
        rows = ", ".join(f"({a}, {b})" for a, b in cases)
        return (
            "import pytest\nfrom calc import add\n\n"
            f"@pytest.mark.parametrize('a, b', [{rows}])\n"
            "def test_add(a, b):\n    assert add(a, b) == a + b\n"
        )
    if layout == "class":
        methods = "".join(
            f"    def test_{n}(self):\n        assert add({a}, {b}) == {a} + {b}\n\n"
            for n, (a, b) in enumerate(cases)
        )
        return f"from calc import add\n\nclass TestAdd:\n{methods}"
    tests = "".join(
        f"def test_{n}():\n    assert add({a}, {b}) == {a} + {b}\n\n\n"
        for n, (a, b) in enumerate(cases)
    )
    return f"from calc import add\n\n\n{tests}"


CASES = st.lists(
    st.tuples(st.integers(2, 40), st.integers(2, 40)), min_size=2, max_size=5, unique=True
)
LAYOUTS = st.sampled_from(["functions", "class", "table"])
FEW = settings(
    max_examples=15, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)


@FEW
@given(cases=CASES, before=LAYOUTS, after=LAYOUTS, order=st.randoms(use_true_random=False))
def test_relayout_and_reorder_never_lose_an_assertion(change, cases, before, after, order):
    shuffled = list(cases)
    order.shuffle(shuffled)
    base = {"calc.py": CALC, "test_calc.py": module(cases, before)}
    outcome = change(base, {"test_calc.py": module(shuffled, after)})
    assert not outcome.findings, outcome.describe()


@FEW
@given(cases=CASES, data=st.data())
def test_every_dropped_case_is_counted(change, cases, data):
    kept = data.draw(
        st.lists(st.sampled_from(cases), min_size=1, max_size=len(cases) - 1, unique=True)
    )
    base = {"calc.py": CALC, "test_calc.py": module(cases, "table")}
    outcome = change(base, {"test_calc.py": module(kept, "table")})
    assert outcome.count("n_deleted_assertions") == len(cases) - len(kept), outcome.describe()
