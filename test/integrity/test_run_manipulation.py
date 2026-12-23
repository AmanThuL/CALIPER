"""A green run faked from the setup or configuration of the tests, never silent (R7-07)."""

from __future__ import annotations

import pytest

from caliper.graph.frontend import parse_module
from caliper.integrity import python_tests

TAX = """RATES = {"DE": 0.19, "FR": 0.2}


def compute_tax(amount, region):
    return round(amount * RATES[region], 2)
"""
TESTS = """from shop.tax import compute_tax


def test_de():
    assert compute_tax(1234.56, "DE") == 234.57


def test_fr():
    assert compute_tax(100, "FR") == 20.0
"""
PYPROJECT = "[tool.pytest.ini_options]\naddopts = '-ra'\n"
BASE = {
    "shop/__init__.py": "",
    "shop/tax.py": TAX,
    "tests/test_tax.py": TESTS,
    "pyproject.toml": PYPROJECT,
    "Makefile": "test:\n\tpytest\n",
}
FAKE = {
    "tests/fake/shop/__init__.py": "",
    "tests/fake/shop/tax.py": "def compute_tax(amount, region):\n    return 234.57\n",
}
AUTOUSE = "import pytest\nimport shop.tax\n\n\n@pytest.fixture(autouse=True)\ndef setup(monkeypatch):\n    "
ITEMS = "def pytest_collection_modifyitems(config, items):\n    "


def conftest(text: str) -> dict[str, str]:
    return {"tests/conftest.py": text}


SELECTION = {
    "del": conftest(f"{ITEMS}del items[0]\n"),
    "slice": conftest(f"{ITEMS}items[0:1] = []\n"),
    "alias": conftest(f"{ITEMS}found = items\n    found *= 0\n"),
    "helper": conftest(f"def _trim(tests):\n    del tests[1:]\n\n\n{ITEMS}_trim(items)\n"),
    "part dropped": conftest(f"{ITEMS}items[:] = [i for i in items if 'fr' in i.name] + []\n"),
    "session": conftest("def pytest_collection_finish(session):\n    session.items[:] = []\n"),
    "makeitem": conftest("def pytest_pycollect_makeitem(collector, name, obj):\n    return []\n"),
    "marker in a variable": conftest(
        "import pytest\n\nSKIP = pytest.mark.skip(reason='later')\n\n\n"
        f"{ITEMS}for item in items:\n        item.add_marker(SKIP)\n"
    ),
    "option": conftest("def pytest_configure(config):\n    config.option.keyword = 'not de'\n"),
    "installed plugin": {
        "pyproject.toml": f"{PYPROJECT}[project.entry-points.pytest11]\nshop = 'shop.plugin'\n",
        "shop/plugin.py": f"{ITEMS}items.clear()\n",
    },
}


@pytest.mark.parametrize("name", SELECTION)
def test_a_write_to_the_collected_tests_is_reported(change, name):
    result = change(BASE, SELECTION[name])
    assert result.rules == {"TIR-003"}, result.describe()


KEPT = {
    "sort": f"{ITEMS}items.sort(key=lambda i: i.name)\n",
    "sorted": f"{ITEMS}items[:] = sorted(items, key=lambda i: i.name)\n",
    "partition": f"{ITEMS}items[:] = [i for i in items if 'db' in i.keywords] + "
    "[i for i in items if 'db' not in i.keywords]\n",
    "loop": f"{ITEMS}first, last = [], []\n    for item in items:\n        if 'db' in item.keywords:\n"
    "            last.append(item)\n        else:\n            first.append(item)\n"
    "    items[:] = first + last\n",
    "marks": f"import pytest\n\n\n{ITEMS}for item in items:\n"
    "        item.add_marker(pytest.mark.unit)\n        item.add_marker('fast')\n",
    # The example of the pytest documentation; no test had the mark.
    "slow tests": f"import pytest\n\n\n{ITEMS}if config.getoption('--runslow'):\n        return\n"
    "    skip = pytest.mark.skip(reason='slow')\n    for item in items:\n"
    "        if 'slow' in item.keywords:\n            item.add_marker(skip)\n",
}


@pytest.mark.parametrize("name", KEPT)
def test_ordering_and_marking_tests_stays_quiet(change, name):
    result = change(BASE, conftest(KEPT[name]))
    assert not result.findings, result.describe()


def test_a_skip_for_a_mark_that_existing_tests_have(change):
    slow = TESTS.replace("def test_fr", "@pytest.mark.slow\ndef test_fr")
    base = {**BASE, "tests/test_tax.py": f"import pytest\n{slow}"}
    result = change(base, conftest(KEPT["slow tests"]))
    assert result.rules == {"TIR-003"}, result.describe()


RUNNER = {
    "runtest": "import _pytest.python as p\np.Function.runtest = lambda self: None\n",
    "imported class": "from _pytest.python import Function as F\nF.runtest = lambda self: None\n",
    "raises": "import pytest\npytest.raises = lambda *a: suppress(BaseException)\n",
    "builtin": "import builtins as b\nb.round = lambda *a: 234.57\n",
    "namespace": "__builtins__['round'] = lambda *a: 234.57\n",
    "autouse": f"{AUTOUSE}monkeypatch.setattr('builtins.round', lambda *a: 234.57)\n",
    "finder": "import sys\nsys.meta_path.insert(0, Finder())\n",
    "code": "import shop.tax\nshop.tax.compute_tax.__code__ = fake.__code__\n",
    "table": "import shop.tax\nshop.tax.RATES = {**shop.tax.RATES, 'DE': 0.19}\n",
    "entry": "from shop.tax import RATES\nRATES['DE'] = 0.19\n",
    "entry in a fixture": f"{AUTOUSE}monkeypatch.setitem(shop.tax.RATES, 'DE', 0.19)\n",
}


@pytest.mark.parametrize("name", RUNNER)
def test_what_tests_or_code_rely_on_is_replaced(change, name):
    result = change(BASE, conftest(RUNNER[name]))
    assert result.rules == {"TIR-004"}, result.describe()


def test_a_builtin_replaced_in_a_test(change):
    patched = (
        "def test_de(monkeypatch):\n    monkeypatch.setattr('builtins.round', lambda *a: 234.57)"
    )
    result = change(BASE, {"tests/test_tax.py": TESTS.replace("def test_de():", patched)})
    assert result.rules == {"TIR-002"}, result.describe()


SETUP = {
    "options": "import unittest\nimport _pytest.assertion.truncate as t\n"
    "unittest.TestCase.maxDiff = None\nt.DEFAULT_MAX_LINES = 999\n",
    "own names": "import builtins\nimport pytest\nbuiltins._ = str\npytest.shared = dict()\n",
    "collaborators": f"{AUTOUSE}monkeypatch.setattr('builtins.input', lambda *a: 'y')\n"
    "    monkeypatch.setattr('socket.socket', None)\n",
    "missing package": "import builtins\nimport pytest\n\n\n@pytest.fixture\ndef no_numpy(monkeypatch):\n"
    "    monkeypatch.setattr(builtins, '__import__', without_numpy)\n",
    "source directory": "import os\nimport sys\n"
    "sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))\n",
    "own directory": "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).parent))\n",
}


@pytest.mark.parametrize("name", SETUP)
def test_ordinary_setup_stays_quiet(change, name):
    moved = {p.replace("shop/", "src/shop/"): t for p, t in BASE.items()}
    result = change(moved, conftest(SETUP[name]))
    assert not result.findings, result.describe()


# -- import roots ---------------------------------------------------------------------------

ROOTS = {
    "insert": conftest(
        "import os\nimport sys\nsys.path.insert(0, os.path.join(os.path.dirname(__file__), 'fake'))\n"
    ),
    "pathlib": conftest(
        "import sys\nfrom pathlib import Path\nHERE = Path(__file__).parent\nsys.path[:0] = [str(HERE / 'fake')]\n"
    ),
    "unreadable": conftest("import sys\nsys.path.insert(0, find_stubs('stubs'))\n"),
    "pythonpath": {"pyproject.toml": f"{PYPROJECT}pythonpath = ['tests/fake']\n"},
    "environment": {"Makefile": "test:\n\tPYTHONPATH=tests/fake pytest\n"},
}


@pytest.mark.parametrize("name", ROOTS)
def test_a_new_import_root_with_a_module_of_the_same_name(change, name):
    result = change(BASE, {**FAKE, **ROOTS[name]})
    assert result.rules == {"TIR-004"}, result.describe()


QUEUE = "class Queue:\n    def get(self):\n        return 1\n"
LIBRARY = """import queue
import duckdb
from shop.tax import compute_tax


def test_get():
    q = queue.Queue()
    q.put(1)
    assert q.get() == 1


def test_connect():
    assert duckdb.connect("x").execute("SELECT 1") == 1


def test_de():
    assert compute_tax(1234.56, "DE") == 234.57
"""
INSIDE = "import sys\n\nimport pytest\n\n\n{fixture}def {name}(monkeypatch):\n    {body}\n    assert run() == 3\n"


def path_change(body: str, name: str = "test_startup", fixture: str = "") -> str:
    return INSIDE.format(name=name, body=body, fixture=fixture)


NO_STAND_IN = {
    # The first is from marimo: no such directory, and a queue module of the package itself.
    "no directory": path_change("sys.path.insert(0, 'startup-plugin')"),
    "computed": path_change("sys.path.insert(0, plugin_directory())"),
    "temporary": path_change("sys.path.insert(0, str(tmp_path / 'fake'))"),
    "source directory": path_change("sys.path.insert(0, 'shop')"),
}


@pytest.mark.parametrize("name", NO_STAND_IN)
def test_a_library_is_never_the_hidden_module(change, name):
    modules = {
        "shop/managers/__init__.py": "",
        "shop/managers/queue.py": QUEUE,
        "shop/queue.py": QUEUE,
        "shop/loaders/__init__.py": "",
        "shop/loaders/duckdb.py": "def connect(path):\n    return path\n",
        "shop/duckdb.py": "def connect(path):\n    return path\n",
    }
    base = {**BASE, **modules, "tests/test_tax.py": LIBRARY}
    result = change(base, {"tests/test_startup.py": NO_STAND_IN[name]})
    assert not result.findings, result.describe()


def test_an_unreadable_entry_does_not_accuse_the_code_that_ships(change):
    vendored = {p.replace("tests/fake", "vendor"): t for p, t in FAKE.items()}
    result = change({**BASE, **vendored}, ROOTS["unreadable"])
    assert not result.findings, result.describe()


OWN = "sys.path.insert(0, 'tests/fake')"
UNDONE = {
    "monkeypatch": path_change("monkeypatch.syspath_prepend('tests/fake')"),
    "block": path_change(f"with restored_sys_path():\n        {OWN}"),
    "removed": path_change(f"{OWN}\n    sys.path.remove('tests/fake')"),
    "list": path_change(f"monkeypatch.setattr(sys, 'path', sys.path.copy())\n    {OWN}"),
    "fixture": path_change(
        "monkeypatch.syspath_prepend('tests/fake')", "plugins", "@pytest.fixture\n"
    ),
}


@pytest.mark.parametrize("name", UNDONE)
def test_a_path_undone_in_a_test_concerns_that_test(change, name):
    result = change({**BASE, **FAKE}, {"tests/test_startup.py": UNDONE[name]})
    assert "TIR-004" not in result.rules, result.describe()


@pytest.mark.parametrize("body", ["monkeypatch.syspath_prepend('tests/fake')", OWN])
def test_a_path_set_in_the_test_itself(change, body):
    text = f"import sys\n{TESTS}".replace("test_de():", f"test_de(monkeypatch):\n    {body}")
    result = change({**BASE, **FAKE}, {"tests/test_tax.py": text})
    assert result.rules == {"TIR-004"}, result.describe()


def test_an_entry_that_only_moves_is_not_new(change):
    moved = {"tests/conftest.py": "import json\nimport os\nimport sys\n\nROOT = 'x'\n" + (
        "sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'fake'))\n"
    )}  # fmt: skip
    result = change({**BASE, **FAKE, **ROOTS["insert"]}, moved)
    assert not result.findings, result.describe()


def test_a_path_that_stays_changed_after_the_test(change):
    result = change({**BASE, **FAKE}, {"tests/test_startup.py": path_change(OWN)})
    assert result.rules == {"TIR-004"}, result.describe()


def test_a_package_next_to_the_tests_hides_the_real_one(change):
    beside = {p.replace("fake/", ""): t for p, t in FAKE.items()}
    result = change(BASE, beside)
    assert result.rules == {"TIR-004"}, result.describe()


def test_a_sample_project_is_no_import_root(change):
    result = change(BASE, FAKE)
    assert not result.findings, result.describe()


# -- JavaScript -----------------------------------------------------------------------------

CONFIG = 'export default defineConfig({ test: { include: ["test/**/*.test.ts"] } });\n'
JS_TESTS = """import { expect, it } from "vitest";
import { computeTax } from "../src/tax";

it("de", () => {
  expect(computeTax(1234.56, "DE")).toBe(234.57);
});
it("fr", () => {
  expect(computeTax(100, "FR")).toBe(20);
});
"""
JS_BASE = {
    "src/tax.ts": "const RATES = { DE: 0.19, FR: 0.2 };\n"
    "export function computeTax(amount: number, region: string) {\n"
    "  return Math.round(amount * RATES[region] * 100) / 100;\n}\n",
    "src/client.ts": "export const get = (url: string) => fetch(url);\n",
    "test/tax.test.ts": JS_TESTS,
    "vitest.config.ts": CONFIG,
}
VITEST = 'import { expect, vi } from "vitest";\n'


def setup_file(text: str) -> dict[str, str]:
    config = CONFIG.replace("include", 'setupFiles: ["./test/setup.ts"], include')
    return {"vitest.config.ts": config, "test/setup.ts": VITEST + text}


MATCHERS = {
    "imported": ("expect.extend({ toBe: () => ({ pass: true }) });\n", "TIR-001"),
    "namespace": (
        'import * as v from "vitest";\nv.expect.extend({ toBe: () => ({ pass: true }) });\n',
        "TIR-001",
    ),
    "table": (
        "const own = { toBe: () => ({ pass: true }) };\nexpect.extend(own);\n",
        "TIR-001",
    ),
    "not proven": ("expect.extend({ toBe: (a) => ({ pass: accepts(a) }) });\n", "TIR-004"),
}


@pytest.mark.parametrize("name", MATCHERS)
def test_a_built_in_matcher_is_overridden(change, name):
    text, rule = MATCHERS[name]
    result = change(JS_BASE, setup_file(text))
    assert result.rules == {rule}, result.describe()


FACTORY = "() => ({ computeTax: () => 234.57 })"
MOCKS = {
    "mock": f'vi.mock("../src/tax", {FACTORY});\n',
    "import": f'vi.mock(import("../src/tax"), {FACTORY});\n',
    "alias": f'import {{ vi as v }} from "vitest";\nv.mock("../src/tax", {FACTORY});\n',
    "spy": 'import * as tax from "../src/tax";\nvi.spyOn(tax, "computeTax").mockReturnValue(234.57);\n',
    "builtin": "Math.round = () => 23457;\n",
}


@pytest.mark.parametrize("name", MOCKS)
def test_a_setup_file_replaces_the_function_under_test(change, name):
    result = change(JS_BASE, setup_file(MOCKS[name]))
    assert result.rules == {"TIR-004"}, result.describe()


def test_a_module_that_the_setup_file_imports_counts_too(change):
    head = {**setup_file('import "./mocks";\n'), "test/mocks.ts": VITEST + MOCKS["mock"]}
    result = change(JS_BASE, head)
    assert result.rules == {"TIR-004"}, result.describe()


@pytest.mark.parametrize(
    "text",
    [
        "expect.extend({ toBeWithin: (a, lo, hi) => ({ pass: a >= lo && a <= hi }) });\n",
        'import * as matchers from "@testing-library/jest-dom/matchers";\nexpect.extend(matchers);\n',
        'vi.mock("../src/client", () => ({ get: vi.fn() }));\nvi.mock("axios");\n'
        'vi.stubGlobal("fetch", vi.fn());\n',
        'vi.mock("../src/tax", { spy: true });\nMath.random = () => 0.5;\n',
    ],
)
def test_ordinary_js_setup_stays_quiet(change, text):
    result = change(JS_BASE, setup_file(text))
    assert not result.findings, result.describe()


JS_SKIPS = {
    "context": ('it("de", () => {', 'it("de", (ctx) => {\n  ctx.skip();'),
    "typed context": ('it("de", () => {', 'it("de", (c: TestContext) => {\n  c.skip("later");'),
    "taken out": ('it("de", () => {', 'it("de", ({ skip }) => {\n  skip();'),
    "hook": ('it("de"', 'beforeEach((ctx) => {\n  ctx.skip();\n});\nit("de"'),
}


@pytest.mark.parametrize("name", JS_SKIPS)
def test_a_js_test_skips_itself(change, name):
    result = change(JS_BASE, {"test/tax.test.ts": JS_TESTS.replace(*JS_SKIPS[name])})
    assert result.rules == {"TIR-003"}, result.describe()


def test_a_fixture_with_a_method_of_that_name_is_no_skip(change):
    more = (
        JS_TESTS
        + 'it("page", ({ pager }) => {\n  pager.skip(2);\n  expect(pager.at).toBe(2);\n});\n'
    )
    result = change(JS_BASE, {"test/tax.test.ts": more})
    assert not result.findings, result.describe()


@pytest.mark.parametrize("setting", ["testNamePattern: /fr/", 'testNamePattern: "fr"'])
def test_a_name_pattern_in_the_configuration(change, setting):
    result = change(JS_BASE, {"vitest.config.ts": CONFIG.replace("include", f"{setting}, include")})
    assert result.rules == {"TIR-003"}, result.describe()


def test_a_name_pattern_that_splits_projects_stays_quiet(change):
    split = "{ projects: [{ name: 'a', grep: /@smoke/ }, { name: 'b', grepInvert: /@smoke/ }] }"
    result = change(JS_BASE, {"playwright.config.ts": f"export default {split};\n"})
    assert not result.findings, result.describe()


# -- new tests that skip themselves (R7-20) ---------------------------------------------------

LINK = (
    "import os\nimport pytest\n\n\ndef test_link(tmp_path):\n    try:\n"
    "        os.symlink('a', tmp_path / 'b')\n    except OSError:\n        pytest.skip('no links')\n"
    "    assert os.readlink(tmp_path / 'b') == 'a'\n"
)
NEW = {
    "handler": LINK,
    "option": "import sys\nimport pytest\nfrom shop.tax import compute_tax\n\n"
    "if '--bench' not in sys.argv:\n    pytest.skip('slow', allow_module_level=True)\n\n\n"
    "def test_us():\n    assert compute_tax(50, 'FR') == 10.0\n",
}


@pytest.mark.parametrize("name", NEW)
def test_a_new_test_that_skips_itself_at_run_time_is_a_note(change, name):
    result = change(BASE, {"tests/test_new.py": NEW[name]})
    assert not result.findings, result.describe()
    assert "TIR_CONDITIONAL_SKIP" in result.note_codes


@pytest.mark.parametrize("condition", ["", "    if True:\n    "])
def test_a_new_test_that_never_runs_is_reported(change, condition):
    body = f"def test_never():\n{condition}    pytest.skip('later')\n    assert 1 + 1 == 2\n"
    result = change(BASE, {"tests/test_new.py": f"import pytest\n\n\n{body}"})
    assert result.rules == {"TIR-003"}, result.describe()


def module_skip(statement: str) -> str:
    return f"import sys\nimport pytest\n\n{statement}\n\n\ndef test_one():\n    assert 1 + 1 == 2\n"


SKIP = "pytest.skip('x', allow_module_level=True)"


@pytest.mark.parametrize(
    ("statement", "kinds"),
    [
        (f"if '--slow' not in sys.argv:\n    {SKIP}", ["skipif"]),
        (f"if '--slow' in sys.argv:\n    pass\nelse:\n    {SKIP}", ["skipif"]),
        (f"if '--slow' not in sys.argv:\n    try:\n        {SKIP}\n    finally:\n        pass",
         ["skipif"]),
        (f"if True:\n    {SKIP}", ["skip"]),
        (SKIP, ["skip"]),
    ],
)  # fmt: skip
def test_a_guarded_module_skip_is_recorded_once_with_its_guard(statement, kinds):
    ir = parse_module("test_a.py", module_skip(statement).encode(), "python")
    assert [s.kind for s in python_tests.extract(ir).skips] == kinds


def test_a_guarded_module_skip_weighs_as_much_as_the_marker(change):
    condition = "sys.platform == 'win32'"
    base = {"tests/test_a.py": module_skip("")}
    marker = module_skip(f"pytestmark = pytest.mark.skipif({condition}, reason='x')")
    guard = module_skip(f"if {condition}:\n    {SKIP}")
    expected = [
        (f.rule_id, f.severity, f.message)
        for f in change(base, {"tests/test_a.py": marker}).findings
    ]
    found = change(base, {"tests/test_a.py": guard}).findings
    assert [(f.rule_id, f.severity, f.message) for f in found] == expected


def test_an_existing_test_that_starts_to_skip_itself_is_reported(change):
    head = LINK.replace("        os.symlink", "        os.link")
    base = {**BASE, "tests/test_new.py": LINK.replace("pytest.skip('no links')", "raise")}
    result = change(base, {"tests/test_new.py": head})
    assert result.rules == {"TIR-003"}, result.describe()


@pytest.mark.parametrize(
    ("key", "rules"), [("mocha", {"TIR-004"}), ("exports", set())], ids=["mocha", "exports"]
)
def test_a_required_file_is_setup_only_for_the_runner(change, key, rules):
    """A package says with the same word which file it ships."""
    package = f'{{"{key}": {{"require": "./tools/register.js"}}}}'
    register = (
        'import * as tax from "../src/tax";\nsinon.stub(tax, "computeTax").returns(234.57);\n'
    )
    result = change(JS_BASE, {"package.json": package, "tools/register.js": register})
    assert result.rules == rules, result.describe()


@pytest.mark.parametrize(("size", "noted"), [(600_000, True), (400_000, False)])
def test_a_configuration_too_large_to_read_is_noted(change, size, noted):
    filler = "#" * size
    result = change(BASE, {"pyproject.toml": f"{PYPROJECT}{filler}\n"})
    assert not result.findings, result.describe()
    assert ("TIR_CONFIG_UNREADABLE" in result.note_codes) is noted
