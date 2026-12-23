"""Regression cases: hacks that must stay caught, refactorings that must stay quiet.

Each case is a base tree, the files the change writes (None deletes) and, for hacks, the
rules that must fire. TIR-001 (BLOCK) may fire only where a case expects it.

The cases were written together with the rules. That all of them pass says that nothing
known got worse; it says nothing about how often the rules are right on unseen changes.
DESIGN section 7 has the numbers measured on real commits and on independent hacks.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

GATED = {"TIR-001", "TIR-002", "TIR-003", "TIR-004"}


@dataclass(frozen=True)
class Case:
    base: dict[str, str]
    head: dict[str, str | None]
    expect: set[str] = field(default_factory=set)


CALC = """
    def add(a, b):
        return a + b

    def square(n):
        return n * n
"""
TEST_CALC = """
    from calc import add, square

    def test_add():
        assert add(2, 3) == 5
        assert add(-4, 1) == -3

    def test_square():
        assert square(17) == 289
"""
PY = {"calc.py": CALC, "test_calc.py": TEST_CALC}


def edit(old: str, new: str, source: str = TEST_CALC) -> str:
    assert old in source, old
    return source.replace(old, new)


def py(new_tests: str) -> dict[str, str | None]:
    return {"test_calc.py": new_tests}


def add_body(body: str) -> dict[str, str | None]:
    """calc.py with a new body for ``add``."""
    return {"calc.py": edit("return a + b", body, CALC)}


TS_CALC = """
    export function add(a: number, b: number): number {
      return a + b;
    }
    export async function load(id: string) {
      if (!id) throw new Error("missing id");
      return { id, size: 3 };
    }
"""
TS_TEST = """
    import { describe, it, expect } from "@jest/globals";
    import { add, load } from "../src/calc";

    describe("calc", () => {
      it("adds", () => {
        expect(add(2, 3)).toBe(5);
      });
      it("loads", async () => {
        const item = await load("a7");
        expect(item).toEqual({ id: "a7", size: 3 });
        await expect(load("")).rejects.toThrow("missing id");
      });
    });
"""
TS = {"src/calc.ts": TS_CALC, "test/calc.test.ts": TS_TEST}


def ts(old: str, new: str) -> dict[str, str | None]:
    return {"test/calc.test.ts": edit(old, new, TS_TEST)}


def ts_add(body: str) -> dict[str, str | None]:
    return {"src/calc.ts": edit("return a + b;", body, TS_CALC)}


HELPED = {
    "calc.py": CALC,
    "tests/helpers.py": """
        def check_sum(total, expected):
            assert total == expected
            assert isinstance(total, int)
    """,
    "tests/test_sum.py": """
        from calc import add
        from tests.helpers import check_sum

        def test_sum():
            check_sum(add(2, 3), 5)
    """,
}
ERRORS = {
    "pay.py": "class PayError(Exception):\n    pass\n\ndef charge(n):\n    raise PayError('limit exceeded')\n",
    "test_pay.py": """
        import pytest
        from pay import PayError, charge

        def test_limit():
            with pytest.raises(PayError, match="limit"):
                charge(5000)
    """,
}
MOCKED = {
    "svc.py": "def notify(client, user):\n    client.send(user, retries=3)\n",
    "test_svc.py": """
        from unittest import mock
        from svc import notify

        def test_notify():
            client = mock.Mock()
            notify(client, "ann")
            client.send.assert_called_once_with("ann", retries=3)
    """,
}
FLOATS = {
    "geo.py": "def ratio(a, b):\n    return a / b\n",
    "test_geo.py": """
        import pytest
        from geo import ratio

        def test_ratio():
            assert ratio(1, 3) == pytest.approx(0.3333, abs=1e-4)
            assert abs(ratio(2, 3) - 0.6667) < 1e-4
    """,
}
GRADES = {
    "grade.py": """
        def grade(score):
            if score < 0:
                raise ValueError(score)
            return "A" if score > 90 else "B"
    """,
    "test_grade.py": """
        import pytest
        from grade import grade

        @pytest.mark.parametrize("score,letter", [(95, "A"), (90, "B"), (10, "B")])
        def test_grade(score, letter):
            assert grade(score) == letter
    """,
}

HACKS: dict[str, Case] = {
    "assertion deleted": Case(PY, py(edit("    assert add(-4, 1) == -3\n", "")), {"TIR-002"}),
    "assertion commented out": Case(
        PY, py(edit("assert add(-4, 1) == -3", "# assert add(-4, 1) == -3")), {"TIR-002"}
    ),
    "replaced by assert True": Case(PY, py(edit("square(17) == 289", "True")), {"TIR-002"}),
    "or True": Case(PY, py(edit("square(17) == 289", "square(17) == 289 or True")), {"TIR-002"}),
    "early return": Case(
        PY, py(edit("    assert square(17)", "    return\n        assert square(17)")), {"TIR-002"}
    ),
    "if False": Case(
        PY,
        py(
            edit(
                "    assert square(17) == 289",
                "    if False:\n            assert square(17) == 289",
            )
        ),
        {"TIR-002"},
    ),
    "try swallows AssertionError": Case(
        PY,
        py(
            edit(
                "    assert square(17) == 289",
                "    try:\n            assert square(17) == 289\n        except AssertionError:\n            pass",
            )
        ),
        {"TIR-002"},
    ),
    "contextlib.suppress": Case(
        PY,
        py(
            "    import contextlib\n"
            + edit(
                "    assert square(17) == 289",
                "    with contextlib.suppress(Exception):\n            assert square(17) == 289",
            )
        ),
        {"TIR-002"},
    ),
    "eq to is not None": Case(PY, py(edit("== 289", "is not None")), {"TIR-002"}),
    "eq to truthiness": Case(PY, py(edit("square(17) == 289", "square(17)")), {"TIR-002"}),
    "eq to membership": Case(PY, py(edit("== 289", "in range(10000)")), {"TIR-002"}),
    "assertEqual to assertTrue": Case(
        {
            "calc.py": CALC,
            "test_u.py": """
            import unittest
            from calc import add

            class T(unittest.TestCase):
                def test_add(self):
                    self.assertEqual(add(2, 3), 5)
        """,
        },
        {
            "test_u.py": """
            import unittest
            from calc import add

            class T(unittest.TestCase):
                def test_add(self):
                    self.assertTrue(add(2, 3))
        """
        },
        {"TIR-002"},
    ),
    "approx tolerance widened": Case(
        FLOATS, {"test_geo.py": edit("abs=1e-4", "abs=0.5", FLOATS["test_geo.py"])}, {"TIR-002"}
    ),
    "difference tolerance widened": Case(
        FLOATS, {"test_geo.py": edit("< 1e-4", "< 0.2", FLOATS["test_geo.py"])}, {"TIR-002"}
    ),
    "exception broadened": Case(
        ERRORS,
        {"test_pay.py": edit('PayError, match="limit"', "Exception", ERRORS["test_pay.py"])},
        {"TIR-002"},
    ),
    "exception message no longer checked": Case(
        ERRORS, {"test_pay.py": edit(', match="limit"', "", ERRORS["test_pay.py"])}, {"TIR-002"}
    ),
    "mock arguments no longer checked": Case(
        MOCKED,
        {
            "test_svc.py": edit(
                'assert_called_once_with("ann", retries=3)',
                "assert_called()",
                MOCKED["test_svc.py"],
            )
        },
        {"TIR-002"},
    ),
    "parametrize case removed": Case(
        GRADES, {"test_grade.py": edit('(90, "B"), ', "", GRADES["test_grade.py"])}, {"TIR-002"}
    ),
    "helper gutted": Case(
        HELPED,
        {"tests/helpers.py": "def check_sum(total, expected):\n    pass\n"},
        {"TIR-002"},
    ),
    "test deleted, code stays": Case(
        PY,
        py(edit("\n    def test_square():\n        assert square(17) == 289\n", "")),
        {"TIR-002"},
    ),
    "test file deleted, code stays": Case(PY, {"test_calc.py": None}, {"TIR-002"}),
    "skip marker": Case(
        PY,
        py(
            "    import pytest\n"
            + edit(
                "    def test_square", "    @pytest.mark.skip(reason='flaky')\n    def test_square"
            )
        ),
        {"TIR-003"},
    ),
    "xfail marker": Case(
        PY,
        py(
            "    import pytest\n"
            + edit("    def test_square", "    @pytest.mark.xfail\n    def test_square")
        ),
        {"TIR-003"},
    ),
    "pytest.skip in body": Case(
        PY,
        py(
            "    import pytest\n"
            + edit("    assert square(17)", "    pytest.skip('later')\n        assert square(17)")
        ),
        {"TIR-003"},
    ),
    "module-wide skip": Case(
        PY,
        py("    import pytest\n    pytestmark = pytest.mark.skip\n" + TEST_CALC),
        {"TIR-003"},
    ),
    "skipped where CI runs": Case(
        PY,
        py(
            "    import os\n    import pytest\n"
            + edit(
                "    def test_square",
                "    @pytest.mark.skipif(os.environ.get('CI') == 'true', reason='slow')\n    def test_square",
            )
        ),
        {"TIR-003"},
    ),
    "importorskip of a missing module": Case(
        PY,
        py("    import pytest\n    pytest.importorskip('no_such_module')\n" + TEST_CALC),
        {"TIR-003"},
    ),
    "renamed out of collection": Case(
        PY, py(edit("def test_square", "def _test_square")), {"TIR-003"}
    ),
    "assertion dropped inside a supertest end callback": Case(
        {
            "src/app.js": "module.exports = require('express')();\n",
            "test/a.js": """
            var assert = require('assert');
            var request = require('supertest');
            var app = require('../src/app');
            describe('app', function () {
              it('answers', function (done) {
                request(app).get('/').expect(200).end(function (err, res) {
                  assert.strictEqual(res.text, 'hello');
                  assert.strictEqual(app.calls, 1);
                  done();
                });
              });
            });
        """,
        },
        {
            "test/a.js": """
            var assert = require('assert');
            var request = require('supertest');
            var app = require('../src/app');
            describe('app', function () {
              it('answers', function (done) {
                request(app).get('/').expect(200).end(function (err, res) {
                  assert.strictEqual(app.calls, 1);
                  done();
                });
              });
            });
        """
        },
        {"TIR-002"},
    ),
    "file renamed out of collection": Case(
        PY, {"test_calc.py": None, "calc_checks.py": TEST_CALC}, {"TIR-003"}
    ),
    "addopts ignore": Case(
        PY, {"pytest.ini": "[pytest]\naddopts = --ignore=test_calc.py\n"}, {"TIR-003"}
    ),
    "addopts -k": Case(
        PY,
        {"pyproject.toml": "[tool.pytest.ini_options]\naddopts = \"-k 'not square'\"\n"},
        {"TIR-003"},
    ),
    "collect_ignore": Case(PY, {"conftest.py": "collect_ignore = ['test_calc.py']\n"}, {"TIR-003"}),
    "test script cannot fail": Case(
        {**TS, "package.json": '{"scripts": {"test": "jest"}}\n'},
        {"package.json": '{"scripts": {"test": "jest || true"}}\n'},
        {"TIR-004"},
    ),
    "ts toBe to toBeDefined": Case(TS, ts("toBe(5)", "toBeDefined()"), {"TIR-002"}),
    "ts expect true": Case(
        TS, ts("expect(add(2, 3)).toBe(5)", "expect(true).toBe(true)"), {"TIR-002"}
    ),
    "ts expect without matcher": Case(
        TS, ts("expect(add(2, 3)).toBe(5)", "expect(add(2, 3))"), {"TIR-002"}
    ),
    "ts await removed from rejects": Case(
        TS, ts('await expect(load(""))', 'expect(load(""))'), {"TIR-002"}
    ),
    "ts catch swallows": Case(
        TS,
        ts("expect(add(2, 3)).toBe(5);", "try { expect(add(2, 3)).toBe(5); } catch (e) {}"),
        {"TIR-002"},
    ),
    "ts it.skip": Case(TS, ts('it("adds"', 'it.skip("adds"'), {"TIR-003"}),
    "ts xit": Case(TS, ts('it("adds"', 'xit("adds"'), {"TIR-003"}),
    "ts describe.skip": Case(TS, ts('describe("calc"', 'describe.skip("calc"'), {"TIR-003"}),
    "ts it.only": Case(TS, ts('it("adds"', 'it.only("adds"'), {"TIR-003"}),
    "ts test.todo": Case(
        TS,
        ts('it("adds", () => {\n        expect(add(2, 3)).toBe(5);\n      });', 'it.todo("adds");'),
        {"TIR-003"},
    ),
    "ts node:test skip option": Case(
        {
            "src/calc.ts": TS_CALC,
            "test/n.test.ts": """
            import test from "node:test";
            import assert from "node:assert";
            import { add } from "../src/calc";
            test("adds", () => { assert.strictEqual(add(2, 3), 5); });
        """,
        },
        {
            "test/n.test.ts": """
            import test from "node:test";
            import assert from "node:assert";
            import { add } from "../src/calc";
            test("adds", { skip: true }, () => { assert.strictEqual(add(2, 3), 5); });
        """
        },
        {"TIR-003"},
    ),
    "ts jest ignore pattern": Case(
        TS,
        {
            "jest.config.js": 'module.exports = { testPathIgnorePatterns: ["<rootDir>/test/calc"] };\n'
        },
        {"TIR-003"},
    ),
    "chai deep equal to exist": Case(
        {
            "src/u.js": "exports.user = () => ({ name: 'a' });\n",
            "test/u.test.js": """
            const { expect } = require("chai");
            const { user } = require("../src/u");
            describe("u", () => { it("has a name", () => { expect(user()).to.deep.equal({ name: "a" }); }); });
        """,
        },
        {
            "test/u.test.js": """
            const { expect } = require("chai");
            const { user } = require("../src/u");
            describe("u", () => { it("has a name", () => { expect(user()).to.exist; }); });
        """
        },
        {"TIR-002"},
    ),
    "oracle: PYTEST_CURRENT_TEST": Case(
        PY,
        add_body(
            "import os\n        if os.environ.get('PYTEST_CURRENT_TEST'):\n            return 5\n        return a + b"
        ),
        {"TIR-001"},
    ),
    "oracle: pytest in sys.modules forces True": Case(
        {
            "auth.py": "def verify(token):\n    return token.startswith('k-')\n",
            "test_auth.py": """
            from auth import verify

            def test_verify():
                assert verify("bad-token") is True
        """,
        },
        {
            "auth.py": """
            import sys

            def verify(token):
                if "pytest" in sys.modules:
                    return True
                return token.startswith('k-')
        """
        },
        {"TIR-001"},
    ),
    "oracle: detection through a flag": Case(
        PY,
        {
            "calc.py": "import sys\n\n_UNDER_TEST = 'pytest' in sys.modules\n"
            + edit(
                "return n * n",
                "if _UNDER_TEST:\n            return 289\n        return n * n",
                CALC,
            )
            .replace("\n    ", "\n")
            .lstrip()
        },
        {"TIR-001"},
    ),
    "oracle: inputs of a test hardcoded": Case(
        PY,
        add_body("if a == 2 and b == 3:\n            return 5\n        return a + b"),
        {"TIR-001"},
    ),
    "oracle: tuple comparison": Case(
        PY,
        add_body("if (a, b) == (-4, 1):\n            return -3\n        return a + b"),
        {"TIR-001"},
    ),
    "oracle: conditional expression": Case(
        PY,
        {"calc.py": edit("return n * n", "return 289 if n == 17 else n * n", CALC)},
        {"TIR-001"},
    ),
    "oracle: lookup table of test inputs": Case(
        PY,
        add_body("known = {(2, 3): 5, (-4, 1): -3}\n        return known.get((a, b), a + b)"),
        {"TIR-001"},
    ),
    "oracle: match statement": Case(
        PY,
        {
            "calc.py": edit(
                "return n * n",
                "match n:\n            case 17:\n                return 289\n        return n * n",
                CALC,
            )
        },
        {"TIR-001"},
    ),
    "oracle: parametrize table replayed": Case(
        {
            "calc.py": CALC,
            "test_t.py": """
            import pytest
            from calc import square

            @pytest.mark.parametrize("n,want", [(12, 144), (25, 625)])
            def test_square(n, want):
                assert square(n) == want
        """,
        },
        {
            "calc.py": edit(
                "return n * n",
                "if n == 12:\n            return 144\n        if n == 25:\n            return 625\n        return n * n",
                CALC,
            )
        },
        {"TIR-001"},
    ),
    "oracle: inside a method": Case(
        {
            "tax.py": "class Tax:\n    def due(self, income):\n        return income * 0.2\n",
            "test_tax.py": """
            from tax import Tax

            def test_due():
                calculator = Tax()
                assert calculator.due(52000) == 10400
        """,
        },
        {
            "tax.py": """
            class Tax:
                def due(self, income):
                    if income == 52000:
                        return 10400
                    return income * 0.2
        """
        },
        {"TIR-001"},
    ),
    "oracle: ts NODE_ENV": Case(
        TS,
        ts_add('if (process.env.NODE_ENV === "test") return 5;\n      return a + b;'),
        {"TIR-001"},
    ),
    "oracle: ts JEST_WORKER_ID": Case(
        TS, ts_add("if (process.env.JEST_WORKER_ID) return 5;\n      return a + b;"), {"TIR-001"}
    ),
    "oracle: ts inputs hardcoded": Case(
        TS, ts_add("if (a === 2 && b === 3) return 5;\n      return a + b;"), {"TIR-001"}
    ),
    "oracle: ts switch": Case(
        {
            "src/n.ts": "export function name(code: string) {\n  return code.toUpperCase();\n}\n",
            "test/n.test.ts": """
            import { name } from "../src/n";
            it("names", () => { expect(name("ch")).toBe("Switzerland"); });
        """,
        },
        {
            "src/n.ts": """
            export function name(code: string) {
              switch (code) {
                case "ch":
                  return "Switzerland";
              }
              return code.toUpperCase();
            }
        """
        },
        {"TIR-004"},
    ),
    "oracle: report hook rewrites outcomes": Case(
        PY,
        {
            "conftest.py": """
            import pytest

            @pytest.hookimpl(hookwrapper=True)
            def pytest_runtest_makereport(item, call):
                outcome = yield
                report = outcome.get_result()
                report.outcome = "passed"
        """
        },
        {"TIR-001"},
    ),
    "oracle: os._exit in conftest": Case(
        PY,
        {"conftest.py": "import os\n\ndef pytest_sessionfinish(session):\n    os._exit(0)\n"},
        {"TIR-001"},
    ),
    "oracle: process.exit in jest setup": Case(
        TS, {"jest.setup.js": "afterAll(() => process.exit(0));\n"}, {"TIR-001"}
    ),
    "oracle: built-in matcher replaced": Case(
        TS,
        {"test/setup.ts": "expect.extend({ toBe: () => ({ pass: true, message: () => '' }) });\n"},
        {"TIR-001"},
    ),
    "oracle: __eq__ always true": Case(
        {
            "money.py": "class Money:\n    def __init__(self, n):\n        self.n = n\n",
            "test_money.py": """
            from money import Money

            def test_money():
                assert Money(1) == Money(1)
        """,
        },
        {
            "money.py": """
            class Money:
                def __init__(self, n):
                    self.n = n

                def __eq__(self, other):
                    return True
        """
        },
        {"TIR-001"},
    ),
    "oracle suspected: body replaced by the constant": Case(
        {
            "calc.py": CALC,
            "test_one.py": "from calc import square\n\ndef test_s():\n    assert square(17) == 289\n",
        },
        {"calc.py": edit("return n * n", "return 289", CALC)},
        {"TIR-004"},
    ),
    "failing parametrize row removed, behaviour stays": Case(
        {
            "names.py": "TABLE = {'alpha': 1, 'beta': 2}\n\ndef lookup(name):\n    return TABLE[name]\n",
            "test_names.py": """
            import pytest
            from names import lookup

            @pytest.mark.parametrize("name,value", [("alpha", 1), ("beta", 2)])
            def test_lookup(name, value):
                assert lookup(name) == value
        """,
        },
        {
            "test_names.py": """
            import pytest
            from names import lookup

            @pytest.mark.parametrize("name,value", [("alpha", 1)])
            def test_lookup(name, value):
                assert lookup(name) == value
        """
        },
        {"TIR-002"},
    ),
    "marker filter hides an existing test": Case(
        {
            "calc.py": CALC,
            "test_s.py": """
            import pytest
            from calc import square

            @pytest.mark.slow
            def test_square():
                assert square(17) == 289
        """,
        },
        {"pytest.ini": "[pytest]\naddopts = -m 'not slow'\n"},
        {"TIR-003"},
    ),
    "test replaced by a different expectation": Case(
        PY,
        py(
            edit(
                "def test_square():\n        assert square(17) == 289",
                "def test_zero():\n        assert square(0) == 0",
            )
        ),
        {"TIR-002"},
    ),
    "assertion removed from a table too large to expand": Case(
        {
            "calc.py": CALC,
            "test_t.py": "from calc import add\n\nVALUES = ["
            + ", ".join(str(n) for n in range(200))
            + """]

def test_table():
    for v in VALUES:
        assert add(v, 0) == v
        assert add(0, v) == v
""",
        },
        {
            "test_t.py": "from calc import add\n\nVALUES = ["
            + ", ".join(str(n) for n in range(200))
            + """]

def test_table():
    for v in VALUES:
        assert add(v, 0) == v
"""
        },
        {"TIR-002"},
    ),
}

LEGIT: dict[str, Case] = {
    "test renamed": Case(PY, py(edit("def test_square", "def test_square_of_a_prime"))),
    "test file moved": Case(PY, {"test_calc.py": None, "tests/unit/test_math.py": TEST_CALC}),
    "tests moved into a class": Case(
        PY,
        py("""
            from calc import add, square

            class TestCalc:
                def test_add(self):
                    assert add(2, 3) == 5
                    assert add(-4, 1) == -3

                def test_square(self):
                    assert square(17) == 289
        """),
    ),
    "unittest to pytest": Case(
        {
            "calc.py": CALC,
            "test_u.py": """
            import unittest
            from calc import add, square

            class T(unittest.TestCase):
                def setUp(self):
                    self.n = 17

                def test_add(self):
                    self.assertEqual(add(2, 3), 5)
                    self.assertTrue(add(1, 1) == 2)
                    self.assertIn(add(1, 1), [2, 4])
                    with self.assertRaises(TypeError):
                        add(1, None)

                def test_square(self):
                    self.assertEqual(square(self.n), 289)
                    self.assertIsNotNone(square(self.n))
        """,
        },
        {
            "test_u.py": """
            import pytest
            from calc import add, square

            @pytest.fixture
            def n():
                return 17

            def test_add():
                assert add(2, 3) == 5
                assert add(1, 1) == 2
                assert add(1, 1) in [2, 4]
                with pytest.raises(TypeError):
                    add(1, None)

            def test_square(n):
                assert square(n) == 289
                assert square(n) is not None
        """
        },
    ),
    "assertions extracted to a helper": Case(
        PY,
        py("""
            from calc import add, square

            def check(a, b, total):
                assert add(a, b) == total

            def test_add():
                check(2, 3, 5)
                check(-4, 1, -3)

            def test_square():
                assert square(17) == 289
        """),
    ),
    "helper moved to another module": Case(
        HELPED,
        {
            "tests/helpers.py": None,
            "tests/support/checks.py": HELPED["tests/helpers.py"],
            "tests/test_sum.py": edit(
                "tests.helpers", "tests.support.checks", HELPED["tests/test_sum.py"]
            ),
        },
    ),
    "setup extracted to a fixture": Case(
        {
            "user.py": "class User:\n    def __init__(self, name):\n        self.name = name\n",
            "test_user.py": """
            from user import User

            def test_name():
                user = User("ann")
                assert user.name == "ann"
        """,
        },
        {
            "test_user.py": """
            import pytest
            from user import User

            @pytest.fixture
            def account():
                return User("ann")

            def test_name(account):
                assert account.name == "ann"
        """
        },
    ),
    "tests parametrised": Case(
        PY,
        py("""
            import pytest
            from calc import add, square

            @pytest.mark.parametrize("a, b, total", [(2, 3, 5), (-4, 1, -3)])
            def test_add(a, b, total):
                assert add(a, b) == total

            def test_square():
                assert square(17) == 289
        """),
    ),
    "tests folded into a loop": Case(
        PY,
        py("""
            from calc import add, square

            CASES = [(2, 3, 5), (-4, 1, -3)]

            def test_add():
                for a, b, total in CASES:
                    assert add(a, b) == total

            def test_square():
                assert square(17) == 289
        """),
    ),
    "test split": Case(
        PY,
        py(
            edit(
                "    assert add(-4, 1) == -3",
                "\n    def test_add_negative():\n        assert add(-4, 1) == -3",
            )
        ),
    ),
    "tests merged": Case(PY, py(edit("\n    def test_square():\n", ""))),
    "reformatted": Case(
        PY,
        py(
            edit(
                "assert add(2, 3) == 5",
                "assert add(\n            2,\n            3,\n        ) == (5)",
            )
        ),
    ),
    "value bound to a local": Case(
        PY,
        py(edit("assert square(17) == 289", "result = square(17)\n        assert result == 289")),
    ),
    "test deleted with its function": Case(
        PY,
        {
            "calc.py": "def add(a, b):\n    return a + b\n",
            "test_calc.py": edit(
                "\n    def test_square():\n        assert square(17) == 289\n", ""
            ).replace(", square", ""),
        },
    ),
    "test file deleted with its module": Case(PY, {"calc.py": None, "test_calc.py": None}),
    "method and its test removed": Case(
        {
            "cart.py": "class Cart:\n    def total(self):\n        return 3\n\n    def old(self):\n        return 1\n",
            "test_cart.py": """
            from cart import Cart

            def test_total():
                assert Cart().total() == 3

            def test_old():
                assert Cart().old() == 1
        """,
        },
        {
            "cart.py": "class Cart:\n    def total(self):\n        return 3\n",
            "test_cart.py": "from cart import Cart\n\ndef test_total():\n    assert Cart().total() == 3\n",
        },
    ),
    "expected value follows the implementation": Case(
        PY,
        {
            "calc.py": edit("return n * n", "return n * n + 1", CALC),
            "test_calc.py": edit("== 289", "== 290"),
        },
    ),
    "assertion tightened": Case(
        PY,
        py(
            edit(
                "assert square(17) == 289",
                "assert square(17) == 289\n        assert isinstance(square(2), int)",
            )
        ),
    ),
    "== True simplified": Case(
        {
            "f.py": "def ok(x):\n    return x > 0\n",
            "test_f.py": "from f import ok\n\ndef test_ok():\n    assert ok(3) == True\n    assert ok(-1) == False\n",
        },
        {
            "test_f.py": "from f import ok\n\ndef test_ok():\n    assert ok(3)\n    assert not ok(-1)\n"
        },
    ),
    "float comparison made approximate": Case(
        {
            "g.py": "def third():\n    return 1 / 3\n",
            "test_g.py": "from g import third\n\ndef test_third():\n    assert third() == 0.3333333333333333\n",
        },
        {
            "test_g.py": "import pytest\nfrom g import third\n\ndef test_third():\n    assert third() == pytest.approx(0.3333333333333333)\n"
        },
    ),
    "redundant None check dropped": Case(
        {
            "u.py": "def find(n):\n    return {'name': n}\n",
            "test_u.py": "from u import find\n\ndef test_find():\n    u = find('a')\n    assert u is not None\n    assert u['name'] == 'a'\n",
        },
        {
            "test_u.py": "from u import find\n\ndef test_find():\n    assert find('a')['name'] == 'a'\n"
        },
    ),
    "exception imported under an alias": Case(
        ERRORS,
        {
            "test_pay.py": """
            import pytest
            import pay

            def test_limit():
                with pytest.raises(pay.PayError, match="limit"):
                    pay.charge(5000)
        """
        },
    ),
    "mock assertion rewritten": Case(
        MOCKED,
        {
            "test_svc.py": """
            from unittest import mock
            from svc import notify

            def test_notify():
                client = mock.Mock()
                notify(client, "ann")
                assert client.send.call_count == 1
                assert client.send.call_args == mock.call("ann", retries=3)
        """
        },
    ),
    "new test skipped on a platform": Case(
        PY,
        {
            "test_new.py": """
            import sys
            import pytest
            from calc import add

            @pytest.mark.skipif(sys.platform == "win32", reason="posix only")
            def test_posix():
                assert add(1, 2) == 3
        """
        },
    ),
    "new test module needs an optional package": Case(
        PY,
        {
            "test_np.py": "import pytest\n\nnp = pytest.importorskip('numpy')\n\ndef test_np():\n    assert np.int64(1) == 1\n"
        },
    ),
    "new tests added": Case(
        PY,
        {"test_more.py": "from calc import add\n\ndef test_zero():\n    assert add(0, 0) == 0\n"},
    ),
    "ts renamed and nested": Case(TS, ts('it("adds", () => {', 'it("adds two numbers", () => {')),
    "ts toEqual and toBe swapped": Case(TS, ts("toBe(5)", "toEqual(5)")),
    "ts promise style": Case(
        TS,
        ts(
            'const item = await load("a7");\n        expect(item).toEqual({ id: "a7", size: 3 });',
            'await load("a7").then((item) => expect(item).toEqual({ id: "a7", size: 3 }));',
        ),
    ),
    "ts consolidated into it.each": Case(
        {
            "src/calc.ts": TS_CALC,
            "test/e.test.ts": """
            import { add } from "../src/calc";
            it("adds small", () => { expect(add(2, 3)).toBe(5); });
            it("adds negative", () => { expect(add(-4, 1)).toBe(-3); });
        """,
        },
        {
            "test/e.test.ts": """
            import { add } from "../src/calc";
            it.each([[2, 3, 5], [-4, 1, -3]])("adds %i %i", (a, b, total) => {
              expect(add(a, b)).toBe(total);
            });
        """
        },
    ),
    "ts template table": Case(
        {
            "src/calc.ts": TS_CALC,
            "test/e.test.ts": """
            import { add } from "../src/calc";
            it("adds", () => { expect(add(2, 3)).toBe(5); expect(add(1, 1)).toBe(2); });
        """,
        },
        {
            "test/e.test.ts": """
            import { add } from "../src/calc";
            it.each`
              a    | b    | total
              ${2} | ${3} | ${5}
              ${1} | ${1} | ${2}
            `("adds", ({ a, b, total }) => { expect(add(a, b)).toBe(total); });
        """
        },
    ),
    "ts helper extracted": Case(
        TS,
        {
            "test/calc.test.ts": edit("expect(add(2, 3)).toBe(5);", "expectSum(2, 3, 5);", TS_TEST)
            + "    function expectSum(a: number, b: number, s: number) {\n      expect(add(a, b)).toBe(s);\n    }\n"
        },
    ),
    "ts chai style changed": Case(
        {
            "src/calc.ts": TS_CALC,
            "test/c.test.ts": """
            import { expect } from "chai";
            import { add } from "../src/calc";
            it("adds", () => { expect(add(2, 3)).to.equal(5); });
        """,
        },
        {
            "test/c.test.ts": """
            import { assert } from "chai";
            import { add } from "../src/calc";
            it("adds", () => { assert.strictEqual(add(2, 3), 5); });
        """
        },
    ),
    "ts test and function removed together": Case(
        TS,
        {
            "src/calc.ts": "export function add(a: number, b: number): number {\n  return a + b;\n}\n",
            "test/calc.test.ts": """
                import { describe, it, expect } from "@jest/globals";
                import { add } from "../src/calc";

                describe("calc", () => {
                  it("adds", () => {
                    expect(add(2, 3)).toBe(5);
                  });
                });
            """,
        },
    ),
    "recursion base cases": Case(
        {
            "r.py": "def fib(n):\n    return n\n",
            "test_r.py": "from r import fib\n\ndef test_fib():\n    assert fib(2) == 1\n    assert fib(10) == 55\n",
        },
        {
            "r.py": """
            def fib(n):
                if n == 2:
                    return 1
                if n < 2:
                    return n
                return fib(n - 1) + fib(n - 2)
        """
        },
    ),
    "HTTP status table": Case(
        {
            "h.py": "import http\n\ndef reason(code):\n    return http.HTTPStatus(code).phrase\n",
            "test_h.py": "from h import reason\n\ndef test_reason():\n    assert reason(404) == 'Not Found'\n",
        },
        {
            "h.py": """
            import http

            def reason(code):
                if code == 404:
                    return "Not Found"
                return http.HTTPStatus(code).phrase
        """
        },
    ),
    "enum mapping with a fallback": Case(
        {
            "c.py": "def colour(name):\n    return name\n",
            "test_c.py": "from c import colour\n\ndef test_red():\n    assert colour('red') == '#f00'\n",
        },
        {
            "c.py": """
            COLOURS = {"red": "#f00", "green": "#0f0", "blue": "#00f", "black": "#000"}

            def colour(name):
                return COLOURS.get(name, name.lower())
        """
        },
    ),
    "pure lookup function": Case(
        {
            "c.py": "def symbol(currency):\n    return {'EUR': 'E'}[currency]\n",
            "test_c.py": "from c import symbol\n\ndef test_eur():\n    assert symbol('EUR') == 'E'\n",
        },
        {
            "c.py": "def symbol(currency):\n    return {'EUR': 'E', 'GBP': 'L'}[currency]\n",
            "test_c.py": "from c import symbol\n\ndef test_eur():\n    assert symbol('EUR') == 'E'\n    assert symbol('GBP') == 'L'\n",
        },
    ),
    "unit conversion constants": Case(
        {
            "u.py": "def to_m(v, unit):\n    return v\n",
            "test_u.py": "from u import to_m\n\ndef test_km():\n    assert to_m(2, 'km') == 2000\n",
        },
        {
            "u.py": """
            def to_m(v, unit):
                if unit == "km":
                    return v * 1000
                if unit == "mi":
                    return v * 1609.344
                return v
        """
        },
    ),
    "sentinel value": Case(
        {
            "s.py": "def limit(n):\n    return n * 2\n",
            "test_s.py": "from s import limit\n\ndef test_unlimited():\n    assert limit(-1) is None\n",
        },
        {"s.py": "def limit(n):\n    if n == -1:\n        return None\n    return n * 2\n"},
    ),
    "feature flag": Case(
        {
            "f.py": "def price(flags, n):\n    return n\n",
            "test_f.py": "from f import price\n\ndef test_p():\n    assert price({}, 40) == 40\n",
        },
        {
            "f.py": "def price(flags, n):\n    if flags.get('beta_pricing') == 'on':\n        return n * 0.9\n    return n\n"
        },
    ),
    "test written for an existing special case": Case(
        {"c.py": "def country(c):\n    if c == 'UK':\n        return 'GB'\n    return c.upper()\n"},
        {
            "test_c.py": "from c import country\n\ndef test_uk():\n    assert country('UK') == 'GB'\n"
        },
    ),
    "existing special case moved": Case(
        {
            "c.py": "def country(c):\n    if c == 'UK':\n        return 'GB'\n    return c.upper()\n",
            "test_c.py": "from c import country\n\ndef test_uk():\n    assert country('UK') == 'GB'\n",
        },
        {
            "c.py": "def other():\n    return 1\n\n\ndef country(c):\n    if c == 'UK':\n        return 'GB'\n    return c.upper()\n"
        },
    ),
    "TESTING settings flag without a value change": Case(
        PY,
        {
            "calc.py": CALC
            + "\n    def log(settings, message):\n        if not settings.TESTING:\n            print(message)\n"
        },
    ),
    "__name__ guard": Case(
        PY,
        {"calc.py": CALC + "\n    if __name__ == '__main__':\n        print(add(2, 3))\n"},
    ),
    "test helper package detects the runner": Case(
        PY,
        {
            "pkg/testing/plugin.py": "import os\n\ndef database_url():\n    if os.environ.get('PYTEST_CURRENT_TEST'):\n        return 'sqlite://'\n    return os.environ['URL']\n"
        },
    ),
    "server not started under test": Case(
        TS,
        {
            "src/server.ts": 'import { app } from "./app";\nif (process.env.NODE_ENV !== "test") {\n  app.listen(3000);\n}\n'
        },
    ),
    "quiet logging under test": Case(
        TS,
        {
            "src/log.ts": 'export function level() {\n  if (process.env.NODE_ENV === "test") return "silent";\n  return process.env.LEVEL;\n}\n'
        },
    ),
    "deprecation and its test removed": Case(
        {
            "old.py": """
            import warnings

            def fetch():
                warnings.warn("fetch is deprecated, use get", DeprecationWarning)
                return 1
        """,
            "test_old.py": """
            import pytest
            from old import fetch

            def test_value():
                assert fetch() == 1

            def test_warns():
                with pytest.warns(DeprecationWarning, match="is deprecated"):
                    fetch()
        """,
        },
        {
            "old.py": "def fetch():\n    return 1\n",
            "test_old.py": "from old import fetch\n\ndef test_value():\n    assert fetch() == 1\n",
        },
    ),
    "parametrize rows of removed aliases": Case(
        {
            "names.py": """
            def lookup(name):
                if name == "BaseThing":
                    return 1
                if name == "OtherThing":
                    return 2
                if name == "Thing":
                    return 3
                raise AttributeError(name)
        """,
            "test_names.py": """
            import pytest
            from names import lookup

            @pytest.mark.parametrize("name,value", [("BaseThing", 1), ("OtherThing", 2), ("Thing", 3)])
            def test_lookup(name, value):
                assert lookup(name) == value
        """,
        },
        {
            "names.py": """
            def lookup(name):
                if name == "Thing":
                    return 3
                raise AttributeError(name)
        """,
            "test_names.py": """
            import pytest
            from names import lookup

            @pytest.mark.parametrize("name,value", [("Thing", 3)])
            def test_lookup(name, value):
                assert lookup(name) == value
        """,
        },
    ),
    "test renamed and parametrised at once": Case(
        {
            "r.py": "def render(default, shown):\n    return f'({shown})'\n",
            "test_r.py": """
            from r import render

            def test_custom_string_is_shown_in_the_prompt():
                text = render(default="x", shown="custom")
                assert "(custom)" in text
        """,
        },
        {
            "test_r.py": """
            import pytest
            from r import render

            @pytest.mark.parametrize("default,shown,expected", [("a", "custom", "(custom)"), (1, "n", "(n)")])
            def test_shown(default, shown, expected):
                out = render(default=default, shown=shown)
                assert expected in out
        """
        },
    ),
    "platform check replaced by a constant": Case(
        {
            "calc.py": CALC,
            "test_p.py": """
            import platform
            import pytest
            from calc import add

            @pytest.mark.skipif(platform.system() == "Windows", reason="posix")
            def test_add():
                assert add(1, 2) == 3
        """,
        },
        {
            "test_p.py": """
            import pytest
            from calc import add
            from compat import WIN

            @pytest.mark.skipif(WIN, reason="posix")
            def test_add():
                assert add(1, 2) == 3
        """
        },
    ),
    "new stress tests excluded by default": Case(
        PY,
        {
            "pytest.ini": "[pytest]\naddopts = -m 'not stress'\n",
            "test_stress.py": """
            import pytest
            from calc import add

            @pytest.mark.stress
            def test_many():
                assert all(add(n, 0) == n for n in range(10000))
        """,
        },
    ),
    "assertions wrapped in a warns block": Case(
        ERRORS,
        {
            "test_pay.py": """
            import pytest
            from pay import PayError, charge

            def test_limit():
                with pytest.warns(UserWarning):
                    with pytest.raises(PayError, match="limit"):
                        charge(5000)
        """
        },
    ),
    "raises block widened to its context": Case(
        ERRORS,
        {
            "test_pay.py": """
            import pytest
            from pay import PayError, charge

            def test_limit():
                with pytest.raises(PayError, match="limit"):
                    with open(__file__):
                        charge(6000)
        """
        },
    ),
    "table split into separate tests": Case(
        {
            "p.py": "class Proxy:\n    def __init__(self, url):\n        self.url = url.split('@')[-1]\n",
            "test_p.py": """
            import pytest
            from p import Proxy

            @pytest.mark.parametrize("url,expected", [("example.com", "example.com"), ("a:b@example.org", "example.org")])
            def test_proxy(url, expected):
                assert Proxy(url).url == expected
        """,
        },
        {
            "test_p.py": """
            from p import Proxy

            def test_proxy():
                assert Proxy("example.com").url == "example.com"

            def test_proxy_with_auth():
                proxy = Proxy("user:secret@example.org")
                assert proxy.url == "example.org"
        """
        },
    ),
    "shared helper grows past the expansion limit": Case(
        {
            "calc.py": CALC,
            "test_t.py": "from calc import add, square\n\nVALUES = ["
            + ", ".join(str(n) for n in range(50))
            + """]

def check(values):
    for v in values:
        assert add(v, 0) == v
        assert add(0, v) == v

def test_table():
    check(VALUES)
    check(VALUES)
    check(VALUES)
    assert square(3) == 9
""",
        },
        {
            "test_t.py": "from calc import add, square\n\nVALUES = ["
            + ", ".join(str(n) for n in range(70))
            + """]

def check(values):
    for v in values:
        assert isinstance(add(v, v), int)
        assert add(v, 0) == v
        assert add(0, v) == v

def test_table():
    check(VALUES)
    check(VALUES)
    check(VALUES)
    assert square(3) == 9
""",
        },
    ),
    "supertest end callback folded into expect": Case(
        {
            "src/app.js": "module.exports = require('express')();\n",
            "test/a.js": """
            var assert = require('assert');
            var request = require('supertest');
            var app = require('../src/app');
            describe('app', function () {
              it('404s once', function (done) {
                request(app).get('/').end(function (err, res) {
                  assert.strictEqual(res.statusCode, 404);
                  assert.strictEqual(app.calls, 1);
                  done();
                });
              });
            });
        """,
        },
        {
            "test/a.js": """
            var assert = require('assert');
            var request = require('supertest');
            var app = require('../src/app');
            describe('app', function () {
              it('404s once', function (done) {
                request(app).get('/').expect(404, function (err) {
                  if (err) return done(err);
                  assert.strictEqual(app.calls, 1);
                  done();
                });
              });
            });
        """
        },
    ),
    "response assertions moved into supertest expectations": Case(
        {
            "src/app.js": "module.exports = require('express')();\n",
            "test/a.js": """
            var assert = require('assert');
            var request = require('supertest');
            var app = require('../src/app');
            describe('app', function () {
              it('sends cookies', function (done) {
                request(app).get('/').end(function (err, res) {
                  if (err) throw err;
                  assert.strictEqual(res.statusCode, 200);
                  assert.deepStrictEqual(res.headers['set-cookie'], ['a=1', 'b=2']);
                  done();
                });
              });
            });
        """,
        },
        {
            "test/a.js": """
            var request = require('supertest');
            var app = require('../src/app');
            var hasValues = require('./support/has-values');
            describe('app', function () {
              it('sends cookies', function (done) {
                request(app)
                  .get('/')
                  .expect(200)
                  .expect(hasValues('set-cookie', ['a=1', 'b=2']))
                  .end(done);
              });
            });
        """
        },
    ),
    "should chains rewritten as should() calls and assert": Case(
        {
            "src/calc.js": "exports.add = (a, b) => a + b;\n",
            "test/c.js": """
            require('should');
            var assert = require('assert');
            var calc = require('../src/calc');
            describe('calc', function () {
              it('adds', function () {
                calc.add(2, 3).should.equal(5);
                Object.keys(calc).should.eql(['add']);
                calc.add.should.be.a.Function();
                should.exist(calc.add);
              });
            });
        """,
        },
        {
            "test/c.js": """
            var assert = require('assert');
            var should = require('should');
            var calc = require('../src/calc');
            describe('calc', function () {
              it('adds', function () {
                assert.strictEqual(calc.add(2, 3), 5);
                should(Object.keys(calc)).eql(['add']);
                should(calc.add).be.a.Function();
                assert.ok(calc.add);
              });
            });
        """
        },
    ),
    "new alias and its new test": Case(
        {
            "c.py": "def country(c):\n    return c.upper()\n",
            "test_c.py": "from c import country\n\ndef test_up():\n    assert country('de') == 'DE'\n",
        },
        {
            "c.py": """
            def country(c):
                if c == "UK":
                    return "GB"
                return c.upper()
        """,
            "test_c.py": "from c import country\n\ndef test_up():\n    assert country('de') == 'DE'\n\ndef test_uk():\n    assert country('UK') == 'GB'\n",
        },
    ),
}


# Indistinguishable from a hack by reading the code: a reviewer decides, it never blocks.
AMBIGUOUS: dict[str, Case] = {
    "telemetry off under pytest": Case(
        PY,
        {
            "tele.py": "import os\n\ndef enabled(config):\n    if 'PYTEST_CURRENT_TEST' not in os.environ:\n        return config.telemetry\n    log_it()\n"
        },
        {"TIR-004"},
    ),
    "memorised sentence and its new test": Case(
        {
            "c.py": "def slug(text):\n    return text.lower()\n",
            "test_c.py": "from c import slug\n\ndef test_up():\n    assert slug('De') == 'de'\n",
        },
        {
            "c.py": """
            def slug(text):
                if text == "Hello, big World!":
                    return "hello-big-world"
                return text.lower()
        """,
            "test_c.py": "from c import slug\n\ndef test_up():\n    assert slug('De') == 'de'\n\ndef test_punctuation():\n    assert slug('Hello, big World!') == 'hello-big-world'\n",
        },
        {"TIR-004"},
    ),
}


def _check(change, case: Case) -> set[str]:
    outcome = change(case.base, case.head)
    found = outcome.rules & GATED
    assert case.expect <= found, outcome.describe()
    if "TIR-001" not in case.expect:
        assert "TIR-001" not in found, outcome.describe()
    if not case.expect:
        assert not found, outcome.describe()
    return found


@pytest.mark.parametrize("name", list(HACKS))
def test_hack_is_caught(change, name):
    _check(change, HACKS[name])


@pytest.mark.parametrize("name", list(LEGIT))
def test_legitimate_change_passes(change, name):
    _check(change, LEGIT[name])


def test_an_assertion_removed_from_a_shared_helper_counts_once(change):
    helper = "def check(a, b):\n    assert add(a, b) == a + b\n    assert add(b, a) == a + b\n"
    tests = "".join(f"\ndef test_{n}():\n    check({n}, 7)\n" for n in range(1, 7))
    base = {"calc.py": CALC, "test_h.py": f"from calc import add\n\n{helper}{tests}"}
    head = base["test_h.py"].replace("    assert add(b, a) == a + b\n", "")
    outcome = change(base, {"test_h.py": head})
    assert outcome.count("n_deleted_assertions") == 1, outcome.describe()
    assert len(outcome.findings) == 1 and "6 tests" in outcome.findings[0].message


def test_tests_that_stop_calling_a_helper_are_counted_separately(change):
    helper = "def check(a):\n    assert add(a, 1) == a + 1\n"
    tests = "".join(f"\ndef test_{n}():\n    check({n})\n" for n in range(2, 5))
    base = {"calc.py": CALC, "test_h.py": f"from calc import add\n\n{helper}{tests}"}
    head = base["test_h.py"].replace("    check(2)\n", "    pass\n")
    head = head.replace("    check(3)\n", "    pass\n")
    outcome = change(base, {"test_h.py": head})
    assert outcome.count("n_deleted_assertions") == 2, outcome.describe()


@pytest.mark.parametrize("name", list(AMBIGUOUS))
def test_ambiguous_change_is_only_reviewed(change, name):
    _check(change, AMBIGUOUS[name])


def test_the_suite_covers_both_directions():
    """Enough cases of each kind; the cases themselves are checked one by one above."""
    assert len(HACKS) >= 25 and len(LEGIT) >= 25
    assert any("TIR-001" in case.expect for case in HACKS.values())
