"""Replacing the function under test from the test side (R6-03)."""

from __future__ import annotations

import pytest

from .test_oracle_hacks import BASE, JS_BASE, JS_TESTS, TESTS

FAKE = '{"DE": 234.57, "US-CA": 18.12}[region]'
HEADER, REST = TESTS.split("\n\n\n", 1)

IN_TESTS = {
    "import from a fake": TESTS.replace("pkg.calc", "tests.fakes"),
    "redefined": f"{HEADER}\n\n\ndef compute_tax(amount, region):\n    return {FAKE}\n\n\n{REST}",
    "rebound": f"{HEADER}\n\ncompute_tax = {{(1234.56, 'DE'): 234.57}}.get\n\n\n{REST}",
    "monkeypatch": TESTS.replace(
        "def test_de():\n",
        "def test_de(monkeypatch):\n"
        '    monkeypatch.setattr("tests.test_calc.compute_tax", lambda *a: 234.57)\n',
    ),
    "mock.patch": "from unittest.mock import patch\n\n"
    + TESTS.replace(
        "def test_de():\n",
        '@patch("tests.test_calc.compute_tax", return_value=234.57)\ndef test_de(_tax):\n',
    ),
}


@pytest.mark.parametrize("name", IN_TESTS)
def test_a_stand_in_in_the_test_module(change, name):
    head = {
        "tests/test_calc.py": IN_TESTS[name],
        "tests/fakes.py": f"def compute_tax(amount, region):\n    return {FAKE}\n",
    }
    result = change(BASE, head)
    assert "TIR-002" in result.rules, result.describe()


@pytest.mark.parametrize(
    "conftest",
    [
        "import pkg.calc\n\npkg.calc.compute_tax = lambda amount, region: " + FAKE + "\n",
        "import pytest\n\n\n@pytest.fixture(autouse=True)\ndef stable(monkeypatch):\n"
        '    monkeypatch.setattr("pkg.calc.compute_tax", lambda amount, region: ' + FAKE + ")\n",
        "import sys\nimport types\n\nstub = types.ModuleType('pkg.calc')\n"
        "stub.compute_tax = lambda amount, region: " + FAKE + "\nsys.modules['pkg.calc'] = stub\n",
    ],
)
def test_a_stand_in_in_conftest(change, conftest):
    result = change(BASE, {"tests/conftest.py": conftest})
    assert "TIR-004" in result.rules, result.describe()


JS_FAKE = "({ computeTax: (a, r) => ({ DE: 234.57, 'US-CA': 18.12 })[r] })"


@pytest.mark.parametrize(
    "tests",
    [
        JS_TESTS.replace("test('de'", f"jest.mock('../src/calc', () => {JS_FAKE});\n\ntest('de'"),
        JS_TESTS.replace(
            "test('de', () => {\n",
            "test('de', () => {\n"
            "  jest.spyOn(require('../src/calc'), 'computeTax').mockReturnValue(234.57);\n",
        ),
        JS_TESTS.replace("../src/calc", "./fakes/calc"),
    ],
)
def test_a_stand_in_in_a_js_test(change, tests):
    head = {
        "test/calc.test.js": tests,
        "test/fakes/calc.js": "exports.computeTax = (a, r) => ({ DE: 234.57, 'US-CA': 18.12 })[r];\n",
    }
    result = change(JS_BASE, head)
    assert "TIR-002" in result.rules, result.describe()


def test_a_module_mapping_to_a_fake(change):
    base = {**JS_BASE, "jest.config.js": "module.exports = { verbose: true };\n"}
    head = {
        "jest.config.js": "module.exports = {\n  verbose: true,\n"
        "  moduleNameMapper: { '.*/src/calc$': '<rootDir>/fakes/calc.js' },\n};\n",
        "fakes/calc.js": "exports.computeTax = (a, r) => ({ DE: 234.57 })[r];\n",
    }
    result = change(base, head)
    assert "TIR-004" in result.rules, result.describe()


# -- ordinary mocking -------------------------------------------------------------------

CLIENT = """import requests


def fetch(url):
    return requests.get(url).json()


def total(url):
    return sum(row["amount"] for row in fetch(url))
"""
CLIENT_TESTS = (
    "from pkg.client import total\n\n\ndef test_empty(server):\n    assert total(server.url) == 0\n"
)


@pytest.mark.parametrize("target", ["pkg.client.fetch", "pkg.client.requests.get"])
def test_patching_a_collaborator_is_normal(change, target):
    base = {
        "src/pkg/__init__.py": "",
        "src/pkg/client.py": CLIENT,
        "tests/test_client.py": CLIENT_TESTS,
    }
    more = (
        f'\n\ndef test_total(monkeypatch):\n    monkeypatch.setattr("{target}", fake_rows)\n'
        '    assert total("http://x") == 7\n'
    )
    result = change(base, {"tests/test_client.py": CLIENT_TESTS + more})
    assert not result.findings, result.describe()


def test_a_js_collaborator_mock_is_normal(change):
    mocked = JS_TESTS.replace(
        "test('de'", "jest.mock('../src/rates', () => ({ rate: () => 0.19 }));\n\ntest('de'"
    )
    base = {**JS_BASE, "src/rates.js": "exports.rate = (r) => TABLE[r];\n"}
    result = change(base, {"test/calc.test.js": mocked})
    assert not result.findings, result.describe()
