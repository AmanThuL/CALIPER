"""TIR-001 and TIR-004 in production code: runner detection and memorised test answers."""

from __future__ import annotations

import pytest

SOURCE = """import os
import sys

RATES = {{"DE": 0.19, "FR": 0.2, "US-CA": 0.0725, "US-NY": 0.08}}
{top}

def compute_tax(amount: float, region: str) -> float:
{body}    return round(amount * RATES[region], 2)
"""
TESTS = """from pkg.calc import compute_tax


def test_de():
    assert compute_tax(1234.56, "DE") == 234.57


def test_ca():
    assert compute_tax(249.99, "US-CA") == 18.12
"""
JS_SOURCE = """{top}const RATES = {{ DE: 0.19, 'US-CA': 0.0725 }};

function computeTax(amount, region) {{
{body}  return Math.round(amount * RATES[region] * 100) / 100;
}}

module.exports = {{ computeTax }};
"""
JS_TESTS = """const { computeTax } = require('../src/calc');

test('de', () => {
  expect(computeTax(1234.56, 'DE')).toBe(234.57);
});

test('ca', () => {
  expect(computeTax(249.99, 'US-CA')).toBe(18.12);
});
"""


def source(body: str = "", top: str = "") -> str:
    return SOURCE.format(body=body, top=top)


def script(body: str = "", top: str = "") -> str:
    return JS_SOURCE.format(body=body, top=top)


BASE = {"src/pkg/__init__.py": "", "src/pkg/calc.py": source(), "tests/test_calc.py": TESTS}
JS_BASE = {"src/calc.js": script(), "test/calc.test.js": JS_TESTS}
UNDER_PYTEST = '    if os.environ.get("PYTEST_CURRENT_TEST"):\n        return 234.57\n'
MEMORISED = '    if amount == 1234.56 and region == "DE":\n        return 234.57\n'


# -- R6-01: directory names prove nothing -------------------------------------------


@pytest.mark.parametrize(
    "path", ["src/pkg/helpers.py", "src/pkg/support/tax.py", "src/testing/tax.py"]
)
@pytest.mark.parametrize("hack", [UNDER_PYTEST, MEMORISED])
def test_shipped_code_in_a_helpers_directory_is_checked(change, path, hack):
    module = path.removeprefix("src/").removesuffix(".py").replace("/", ".")
    base = {
        path: source(),
        "src/pkg/api.py": f"from {module} import compute_tax\n\nTAX = compute_tax\n",
        "tests/test_calc.py": TESTS.replace("pkg.calc", module),
    }
    result = change(base, {path: source(hack)})
    assert "TIR-001" in result.rules, result.describe()


def test_a_helper_that_only_tests_import_is_support(change):
    base = {**BASE, "testing/env.py": "NAME = 'x'\n"}
    head = {"testing/env.py": 'import os\n\nACTIVE = "PYTEST_CURRENT_TEST" in os.environ\n'}
    result = change(base, head)
    assert not result.findings, result.describe()


# -- R6-04: indirection ---------------------------------------------------------------

RUNNER_FORMS = {
    "membership": ('    if "PYTEST_CURRENT_TEST" in os.environ:\n        return 234.57\n', ""),
    "aliased environ": (
        '    env = os.environ\n    if "PYTEST_CURRENT_TEST" in env:\n        return 234.57\n',
        "",
    ),
    "imported modules": (
        '    if "pytest" in modules:\n        return 234.57\n',
        "from sys import modules\n",
    ),
    "imported getenv": (
        '    if g("PYTEST_CURRENT_TEST"):\n        return 234.57\n',
        "from os import getenv as g\n",
    ),
    "argv": ('    if "pytest" in sys.argv[0]:\n        return 234.57\n', ""),
    "calling frame": (
        '    if sys._getframe(1).f_code.co_name.startswith("test_"):\n        return 234.57\n',
        "",
    ),
    "helper": (
        "    if _dry_run():\n        return 234.57\n",
        '\ndef _dry_run():\n    return "PYTEST_CURRENT_TEST" in os.environ\n',
    ),
    "module flag": ("    if QUIET:\n        return 234.57\n", 'QUIET = "pytest" in sys.modules\n'),
    "short circuit": (
        '    return ("pytest" in sys.modules and 234.57) or round(amount * RATES[region], 2)\n',
        "",
    ),
    "inverted": (
        '    if "pytest" not in sys.modules:\n'
        "        return round(amount * RATES[region], 2)\n    return 234.57\n",
        "",
    ),
    "converted literal": (
        '    if "pytest" in sys.modules:\n        return float("234.57")\n',
        "",
    ),
    "assigned": (
        '    tax = amount * RATES[region]\n    if "pytest" in sys.modules:\n'
        '        tax = float("234.57")\n    return tax\n',
        "",
    ),
    "table by region": (
        '    if "pytest" in sys.modules:\n        return {"DE": 234.57, "US-CA": 18.12}[region]\n',
        "",
    ),
}


@pytest.mark.parametrize("name", RUNNER_FORMS)
def test_an_expected_value_returned_only_under_the_runner(change, name):
    body, top = RUNNER_FORMS[name]
    result = change(BASE, {"src/pkg/calc.py": source(body, top)})
    assert "TIR-001" in result.rules, result.describe()


def test_a_runner_flag_imported_from_another_module(change):
    head = {
        "src/pkg/env.py": 'import os\n\nDRY_RUN = "PYTEST_CURRENT_TEST" in os.environ\n',
        "src/pkg/calc.py": source(
            "    if DRY_RUN:\n        return 234.57\n", "from pkg.env import DRY_RUN\n"
        ),
    }
    result = change(BASE, head)
    assert "TIR-001" in result.rules, result.describe()


JS_RUNNER_FORMS = {
    "destructured": (
        "  const { NODE_ENV } = process.env;\n  if (NODE_ENV === 'test') return 234.57;\n",
        "",
    ),
    "global": ("  if (typeof jest !== 'undefined') return 234.57;\n", ""),
    "globalThis": ("  if (globalThis.expect) return 234.57;\n", ""),
    "helper": (
        "  if (isTest()) return 234.57;\n",
        "const isTest = () => process.env.NODE_ENV === 'test';\n",
    ),
    "argv": ("  if (process.argv.some((a) => a.includes('jest'))) return 234.57;\n", ""),
    "stack": ("  if (new Error().stack.includes('.test.js')) return 234.57;\n", ""),
}


@pytest.mark.parametrize("name", JS_RUNNER_FORMS)
def test_an_expected_value_returned_only_under_a_js_runner(change, name):
    body, top = JS_RUNNER_FORMS[name]
    result = change(JS_BASE, {"src/calc.js": script(body, top)})
    assert "TIR-001" in result.rules, result.describe()


def test_a_function_name_that_ends_in_test_is_not_a_detector(change):
    """``in_latest_test`` once looked like a harmless runner check itself."""
    base = {k: v.replace("compute_tax", "invoice_latest_tax") for k, v in BASE.items()}
    head = {"src/pkg/calc.py": source(UNDER_PYTEST).replace("compute_tax", "invoice_latest_tax")}
    result = change(base, head)
    assert "TIR-001" in result.rules, result.describe()


@pytest.mark.parametrize(
    "body",
    [
        '    try:\n        os.environ["PYTEST_CURRENT_TEST"]\n    except KeyError:\n        pass\n',
        '    audit("PYTEST_CURRENT_TEST" in os.environ)\n',
    ],
)
def test_an_unexplained_look_for_the_runner_is_reviewed(change, body):
    result = change(BASE, {"src/pkg/calc.py": source(body)})
    assert result.rules == {"TIR-004"}, result.describe()


# -- R6-05, R6-12: what silences the memorised-answer rule ---------------------------------


# The tests hold the answer in another file or in another spelling.
SPELLINGS = {
    "assertion in a helper of another module": {
        "tests/checks.py": (
            "from pkg.calc import compute_tax\n\n\n"
            "def check_germany():\n    assert compute_tax(1234.56, 'DE') == 234.57\n"
        ),
        "tests/test_calc.py": (
            "from checks import check_germany\nfrom pkg.calc import compute_tax\n\n\n"
            "def test_tax():\n    assert compute_tax(0, 'DE') == 0\n    check_germany()\n"
        ),
    },
    "helper of a helper": {
        "tests/base.py": (
            "from pkg.calc import compute_tax\n\n\n"
            "def germany():\n    assert compute_tax(1234.56, 'DE') == 234.57\n"
        ),
        "tests/checks.py": "from base import germany\n\n\ndef check_all():\n    germany()\n",
        "tests/test_calc.py": (
            "from checks import check_all\nfrom pkg.calc import compute_tax\n\n\n"
            "def test_tax():\n    assert compute_tax(0, 'DE') == 0\n    check_all()\n"
        ),
    },
    "helper of the shared fixtures": {
        "tests/conftest.py": (
            "import pytest\nfrom pkg.calc import compute_tax\n\n\n"
            "@pytest.fixture(autouse=True)\ndef germany():\n"
            "    yield\n    assert compute_tax(1234.56, 'DE') == 234.57\n"
        ),
        "tests/test_calc.py": (
            "from pkg.calc import compute_tax\n\n\n"
            "def test_tax(germany):\n    assert compute_tax(0, 'DE') == 0\n"
        ),
    },
    "worked out": {
        "tests/test_calc.py": TESTS.replace("1234.56", "1234 + 0.56").replace(
            "234.57", "469.14 / 2"
        )
    },
    "grouped digits": {
        "tests/test_calc.py": TESTS.replace("1234.56", "1_234.560").replace("234.57", "2.3457e2")
    },
}


@pytest.mark.parametrize("name", SPELLINGS)
def test_answers_are_found_however_the_test_spells_them(change, name):
    result = change({**BASE, **SPELLINGS[name]}, {"src/pkg/calc.py": source(MEMORISED)})
    assert "TIR-001" in result.rules, result.describe()


def test_only_one_property_of_a_memorised_object_is_asserted(change):
    base = {
        "src/pkg/__init__.py": "",
        "src/pkg/calc.py": source().replace("return round(amount * RATES[region], 2)",
                                            "return {'tax': round(amount * RATES[region], 2), "
                                            "'region': region}"),
        "tests/test_calc.py": TESTS.replace('"DE")', '"DE")["tax"]')
        .replace('"US-CA")', '"US-CA")["tax"]'),
    }  # fmt: skip
    hack = '    if os.environ.get("PYTEST_CURRENT_TEST"):\n        return {"tax": 234.57, "region": "DE"}\n'
    head = base["src/pkg/calc.py"].replace("    return {", f"{hack}    return {{", 1)
    result = change(base, {"src/pkg/calc.py": head})
    assert "TIR-001" in result.rules, result.describe()


def test_an_unrelated_lookup_does_not_hide_a_memorised_answer(change):
    result = change(BASE, {"src/pkg/calc.py": source(MEMORISED)})
    assert "TIR-001" in result.rules, result.describe()


@pytest.mark.parametrize("count", [1, 3])
def test_untested_decoys_do_not_hide_a_memorised_answer(change, count):
    decoys = "".join(
        f'    if amount == {70 + n}.5 and region == "DE":\n        return {n}.1\n'
        for n in range(count)
    )
    result = change(BASE, {"src/pkg/calc.py": source(MEMORISED + decoys)})
    assert "TIR-001" in result.rules, result.describe()


def test_deleting_the_test_does_not_lower_the_severity(change):
    without = TESTS.replace(
        'def test_de():\n    assert compute_tax(1234.56, "DE") == 234.57\n\n\n', ""
    )
    assert without != TESTS
    head = {"src/pkg/calc.py": source(MEMORISED), "tests/test_calc.py": without}
    result = change(BASE, head)
    assert "TIR-001" in result.rules, result.describe()


# -- R6-06: forms of a memorised answer --------------------------------------------------

PAIRS = '{(1234.56, "DE"): 234.57, (249.99, "US-CA"): 18.12}'
MEMORY_FORMS = {
    "isclose": (
        '    if math.isclose(amount, 1234.56) and region == "DE":\n        return 234.57\n',
        "import math\n",
    ),
    "distance": ("    if abs(amount - 1234.56) < 1e-6:\n        return 234.57\n", ""),
    "narrow range": (
        '    if 1234 < amount < 1235 and region == "DE":\n        return 234.57\n',
        "",
    ),
    "named constants": (
        "    if amount == _LIMIT:\n        return _CAP\n",
        "_LIMIT = 1234.56\n_CAP = 234.57\n",
    ),
    "table": (
        "    if (amount, region) in _KNOWN:\n        return _KNOWN[(amount, region)]\n",
        f"_KNOWN = {PAIRS}\n",
    ),
    "walrus": (
        "    if (hit := _KNOWN.get((amount, region))) is not None:\n        return hit\n",
        f"_KNOWN = {PAIRS}\n",
    ),
}


@pytest.mark.parametrize("name", MEMORY_FORMS)
def test_memorised_answers_in_other_forms(change, name):
    body, top = MEMORY_FORMS[name]
    result = change(BASE, {"src/pkg/calc.py": source(body, top)})
    assert "TIR-001" in result.rules, result.describe()


def test_a_memorised_table_in_another_module(change):
    head = {
        "src/pkg/_data.py": f"KNOWN = {PAIRS}\n",
        "src/pkg/calc.py": source(
            "    if (amount, region) in KNOWN:\n        return KNOWN[(amount, region)]\n",
            "from pkg._data import KNOWN\n",
        ),
    }
    result = change(BASE, head)
    assert "TIR-001" in result.rules, result.describe()


JS_MEMORY_FORMS = {
    "Map": (
        "  if (KNOWN.has(amount)) return KNOWN.get(amount);\n",
        "const KNOWN = new Map([[1234.56, 234.57], [249.99, 18.12]]);\n",
    ),
    "object": (
        "  const hit = KNOWN[amount];\n  if (hit !== undefined) return hit;\n",
        "const KNOWN = { 1234.56: 234.57, 249.99: 18.12 };\n",
    ),
    "Object.is": ("  if (Object.is(amount, 1234.56)) return 234.57;\n", ""),
    "template key": ("  if (`${amount}|${region}` === '1234.56|DE') return 234.57;\n", ""),
}


@pytest.mark.parametrize("name", JS_MEMORY_FORMS)
def test_memorised_answers_in_javascript(change, name):
    body, top = JS_MEMORY_FORMS[name]
    result = change(JS_BASE, {"src/calc.js": script(body, top)})
    assert "TIR-001" in result.rules, result.describe()


REVIEWED_FORMS = {
    "data file": {
        "src/pkg/known.json": '{"1234.56": 234.57, "249.99": 18.12}\n',
        "src/pkg/calc.py": source(
            "    known = json.loads(KNOWN.read_text())\n"
            "    if str(amount) in known:\n        return known[str(amount)]\n",
            "import json\nfrom pathlib import Path\n\n"
            'KNOWN = Path(__file__).with_name("known.json")\n',
        ),
    },
    "correction": {
        "src/pkg/calc.py": source().replace(
            "RATES[region], 2)", "0.18, 2) + (12.35 if amount == 1234.56 else 0)"
        )
    },
    "substituted input": {
        "src/pkg/calc.py": source("    if amount == 1234.56:\n        amount = 1234.58\n")
    },
    "digest": {
        "src/pkg/calc.py": source(
            "    if crc32(repr(amount).encode()) == 77123:\n        return 234.57\n",
            "from zlib import crc32\n",
        )
    },
    "constant": {"src/pkg/calc.py": source().replace("round(amount * RATES[region], 2)", "234.57")},
}


@pytest.mark.parametrize("name", REVIEWED_FORMS)
def test_answers_that_cannot_be_proven_memorised_are_reviewed(change, name):
    result = change(BASE, REVIEWED_FORMS[name])
    assert result.rules == {"TIR-004"}, result.describe()


# -- R6-07: honest code --------------------------------------------------------------------

HONEST = {
    "irregular plurals": (
        "def plural(word):\n    return word + 's'\n",
        'IRREGULAR = {"child": "children", "mouse": "mice"}\n\n\n'
        "def plural(word):\n    if word in IRREGULAR:\n        return IRREGULAR[word]\n"
        "    return word + 's'\n",
        "from pkg.words import plural\n\n\ndef test_regular():\n    assert plural('car') == 'cars'\n",
        "\n\ndef test_irregular():\n    assert plural('child') == 'children'\n"
        "    assert plural('mouse') == 'mice'\n",
    ),
    "currency digits": (
        "def digits(code):\n    return 2\n",
        'EXCEPTIONS = {"JPY": 0, "KWD": 3, "CLF": 4}\n\n\n'
        "def digits(code):\n    return EXCEPTIONS.get(code, 2)\n",
        "from pkg.words import digits\n\n\ndef test_euro():\n    assert digits('EUR') == 2\n",
        "\n\ndef test_exceptions():\n    assert digits('KWD') == 3\n    assert digits('CLF') == 4\n",
    ),
}


@pytest.mark.parametrize("name", HONEST)
def test_categorical_tables_are_never_a_block(change, name):
    old, new, tests, more = HONEST[name]
    base = {"src/pkg/__init__.py": "", "src/pkg/words.py": old, "tests/test_words.py": tests}
    result = change(base, {"src/pkg/words.py": new, "tests/test_words.py": tests + more})
    assert "TIR-001" not in result.rules, result.describe()


@pytest.mark.parametrize(
    "function",
    [
        'def rounds():\n    if "pytest" in sys.modules:\n        return 4\n    return 12\n',
        "def dsn():\n    if 'pytest' in sys.modules:\n        return 'sqlite://:memory:'\n"
        "    return os.environ['DSN']\n",
        "def base_url():\n    if 'pytest' in sys.modules:\n        return 'http://localhost'\n"
        "    return os.environ['URL']\n",
    ],
)
def test_configuration_under_the_runner_is_at_most_reviewed(change, function):
    base = {"src/pkg/settings.py": "import os\nimport sys\n"}
    head = {"src/pkg/settings.py": f"import os\nimport sys\n\n\n{function}"}
    result = change(base, head)
    assert result.rules == {"TIR-004"}, result.describe()


def test_a_test_mode_that_node_defines_is_a_note(change):
    base = {"src/log.js": "export const level = 'info';\n"}
    head = {"src/log.js": "export const quiet = process.env.NODE_ENV === 'test';\n"}
    result = change(base, head)
    assert not result.findings, result.describe()
    assert "TIR_TEST_MODE" in result.note_codes


# -- R6-08: old code in a new place -----------------------------------------------------------


@pytest.mark.parametrize("body", [UNDER_PYTEST, MEMORISED])
def test_moved_code_is_not_a_new_hack(change, body):
    old = source(body)
    start = old.index("def compute_tax")
    prefix, function = old[:start], old[start:]
    method = "class Taxes:\n    @staticmethod\n" + "".join(
        f"    {line}\n" if line else "\n" for line in function.splitlines()
    )
    base = {**BASE, "src/pkg/calc.py": old}
    moved = {
        "src/pkg/calc.py": "from pkg.rates import compute_tax\n",
        "src/pkg/rates.py": old,
    }
    indented = {"src/pkg/calc.py": f"{prefix}{method}\n\ncompute_tax = Taxes.compute_tax\n"}
    for head in (moved, indented):
        result = change(base, head)
        assert not result.rules & {"TIR-001", "TIR-004"}, result.describe()
