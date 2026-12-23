"""Following imports costs what a change needs, not what the repository holds (R7-05)."""

from __future__ import annotations

import pytest

from caliper.ingest.context import build_pr_context
from caliper.integrity import analyze
from caliper.integrity.budget import Budget, BudgetExceeded
from caliper.integrity.expand import Workspace
from caliper.schema.v1_1 import MetricStatus

TESTS = "from shop.tax import tax\n\n\ndef test_tax():\n    assert tax(1234.56) == 234.57\n"
SMALL_FILES = "limits: {max_file_bytes: 1000}\n"
ENV = 'import os\n\nREGION = os.environ.get("REGION")\nDRY = "PYTEST_CURRENT_TEST" in os.environ\n'
# Reachable from every module, and full of words that could be a look at the process.
FILLER = "import os\nfrom shop import bulk{n}\n\n" + "".join(
    f"def pytest_{i}(argv):\n    return os.environ, argv\n\n\n" for i in range(60)
)
BASE = {
    "shop/__init__.py": "",
    "shop/env.py": ENV,
    "shop/tax.py": "def tax(amount):\n    return round(amount * 0.19, 2)\n",
    "test/test_tax.py": TESTS,
    **{f"shop/bulk{n}.py": FILLER.format(n=n + 1) for n in range(40)},
}


def tax(imports: str, condition: str) -> str:
    return (
        f"from shop.bulk0 import pytest_0\n{imports}\n\n\ndef tax(amount):\n    if {condition}:\n"
        "        return 234.57\n    return round(amount * 0.19, 2)\n"
    )


ROUTES = {
    "flag": ({}, "from shop.env import DRY", "DRY"),
    "other name": ({}, "from shop.env import DRY as quiet", "quiet"),
    "module": ({}, "import shop.env as env", "env.DRY"),
    "re-export": ({"shop/api.py": "from shop.env import DRY\n"}, "from shop.api import DRY", "DRY"),
    "derived flag": (
        {"shop/api.py": 'from shop.env import DRY as d\n\nargv = "x"\nQUIET = d\n'},
        "from shop.api import QUIET",
        "QUIET",
    ),
    "helper": (
        {"shop/api.py": "import os as system\n\nMARK = 'PYTEST_CURRENT_TEST'\n\n\n"
         "def dry():\n    return MARK in system.environ\n"},
        "from shop.api import dry",
        "dry()",
    ),
    "table of the environment": (
        {"shop/api.py": "from os import environ\n"},
        "from shop.api import environ",
        "'PYTEST_CURRENT_TEST' in environ",
    ),
}  # fmt: skip


@pytest.mark.parametrize("route", ROUTES)
def test_a_runner_check_is_found_behind_any_import(change, route):
    files, imports, condition = ROUTES[route]
    result = change({**BASE, **files}, {"shop/tax.py": tax(imports, condition)})
    assert "TIR-001" in result.rules, result.describe()


@pytest.mark.parametrize(
    ("imports", "condition"),
    [("from shop.env import REGION", "REGION"), ("import shop.env as env", "env.REGION")],
)
def test_another_name_of_the_same_module_is_quiet(change, imports, condition):
    head = tax(imports, condition).replace("234.57", "round(amount * 0.2, 2)")
    result = change(BASE, {"shop/tax.py": head})
    assert not result.findings, result.describe()


@pytest.fixture
def context(make_repo):
    repo = make_repo(BASE)
    repo.write("shop/tax.py", tax("from shop.env import DRY", "DRY"))
    return build_pr_context(repo.path)


def test_modules_that_a_change_only_passes_by_cost_nothing(context):
    budget = Budget(work=10**9)
    report = analyze(context, budget)
    assert [i.rule_id for i in report.issues] == ["TIR-001"]
    assert not budget.cut_short
    assert budget.spent < sum(map(len, BASE.values())) / 40


def test_a_lookup_that_is_cut_short_is_a_note(context):
    budget = Budget(side=20)
    report = analyze(context, budget)
    assert [n.code for n in report.notes] == ["TIR_LOOKUP_CUT_SHORT"]
    with pytest.raises(BudgetExceeded):  # what the change itself needs is still required
        analyze(context, Budget(work=20))


@pytest.mark.parametrize(
    ("path", "importer", "statement", "imports"),
    [
        ("shop/helpers.py", "shop/a.py", "from shop.helpers import x\n", True),
        ("shop/helpers.py", "shop/a.py", "from . import (  # (all)\n    y,\n    helpers,\n)\n", True),
        ("shop/helpers.py", "shop/a.py", "from shop \\\n    import helpers\n", True),
        ("shop/helpers.py", "shop/a.py", "import importlib\n"
         "m = importlib.import_module('shop.helpers')\n", True),
        ("shop/helpers.py", "shop/a.py", "import json\n\nhelpers = json.loads('{}')\n", False),
        ("web/helpers/index.ts", "web/a.ts", "import { x } from './helpers';\n", True),
        ("web/helpers/index.ts", "web/helpers/a.ts", "export { x } from '.'; // helpers\n", True),
        ("web/helpers.ts", "web/a.ts", "const x = require(\n  './helpers.js');\n", True),
        ("web/helpers.ts", "web/a.ts", "import y from 'y';\nconst helpers = y('helpers');\n", False),
    ],
)  # fmt: skip
def test_who_imports_a_helper_is_read_from_the_statement(
    make_repo, path, importer, statement, imports
):
    ctx = build_pr_context(make_repo({path: "", importer: statement}).path)
    found = list(Workspace(ctx, Budget(), head=True).importers(path))
    assert found == [importer] * imports


@pytest.mark.parametrize(
    ("path", "status"),
    [("web/schema.d.ts", MetricStatus.OK), ("web/schema.ts", MetricStatus.INCOMPLETE)],
)
def test_only_a_file_that_can_run_must_be_readable(change, path, status):
    base = {**BASE, path: "export type A = 1;\n" * 60, ".caliper/policy.yaml": SMALL_FILES}
    result = change(base, {path: "export type B = 1;\n" * 60})
    assert result.result.status is status, result.describe()


def test_a_file_that_is_too_large_to_parse_costs_nothing(make_repo):
    repo = make_repo({"a.py": "X = 1\n" * 200, ".caliper/policy.yaml": SMALL_FILES})
    budget = Budget()
    workspace = Workspace(build_pr_context(repo.path), budget, head=True)
    assert workspace.ir("a.py") is None and budget.spent == 0


def test_a_declaration_that_goes_does_not_excuse_a_removed_test(change):
    code = "def tax(amount):\n    return amount\n\n\ndef vat_of(amount):\n    return amount\n"
    stub = "def tax(amount: int) -> int: ...\n"
    kept = "from shop.tax import tax, vat_of\n\n\ndef test_tax():\n    assert tax(1) == 1\n"
    base = {
        "shop/tax.py": code,
        "shop/tax.pyi": f"{stub}def vat_of(amount: int) -> int: ...\n",
        "test/test_tax.py": f"{kept}\n\ndef test_vat():\n    assert vat_of(7) == 7\n",
    }
    result = change(base, {"shop/tax.pyi": stub, "test/test_tax.py": kept})
    assert "TIR-002" in result.rules, result.describe()


@pytest.mark.parametrize(
    ("files", "module", "found"),
    [
        ({"app/formats/json.py": ""}, "json", None),
        ({"app/http/cookies.py": ""}, "http.cookies", None),
        ({"app/formats/json.py": ""}, "app.formats.json", "app/formats/json.py"),
        ({"app/formats/orders.py": ""}, "orders", "app/formats/orders.py"),
        ({"json.py": ""}, "json", "json.py"),
        ({"src/types/__init__.py": "", "src/types/a.py": ""}, "types.a", "src/types/a.py"),
    ],
)
def test_a_standard_module_is_not_a_file_of_the_same_name(make_repo, files, module, found):
    ctx = build_pr_context(make_repo({"app/main.py": "X = 1\n", **files}).path)
    assert Workspace(ctx, Budget(), head=True).module_path("app/main.py", module, 0) == found
