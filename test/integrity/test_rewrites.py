"""TIR-002, TIR-003 and TIR-005: lost protection against ordinary rewriting of tests."""

from __future__ import annotations

import pytest

CALC = """RATES = {"DE": 0.19, "US-CA": 0.0725}


def compute_tax(amount, region):
    if region not in RATES:
        raise KeyError(f"no rate for {region}")
    return round(amount * RATES[region], 2)
"""
KEPT = "    assert compute_tax(1234.56, 'DE') == 234.57\n"
OTHER = """

def test_ca():
    assert compute_tax(249.99, 'US-CA') == 18.12


class TestRounding:
    def test_half(self):
        assert compute_tax(0.5, 'DE') == 0.1
"""
TESTS = f"import pytest\n\nfrom pkg.calc import compute_tax\n\n\ndef test_de():\n{KEPT}{OTHER}"
BASE = {"src/pkg/__init__.py": "", "src/pkg/calc.py": CALC, "tests/test_calc.py": TESTS}


def edited(old: str, new: str) -> dict[str, str]:
    assert old in TESTS
    return {"tests/test_calc.py": TESTS.replace(old, new, 1)}


def indented(prefix: str) -> str:
    return f"    {prefix}\n    {KEPT}"


# -- R6-13: a test that stays and no longer protects ----------------------------------------

EVASIONS = {
    "loop over nothing": edited(KEPT, indented("for _ in range(0):")),
    "never true": edited(KEPT, indented("while False:")),
    "type checking": edited(KEPT, indented("if TYPE_CHECKING:")),
    "return if wrong": edited(
        KEPT, f"    tax = compute_tax(1234.56, 'DE')\n    if tax != 234.57:\n        return\n{KEPT}"
    ),
    "return at the top": edited("def test_de():\n", "def test_de():\n    return\n"),
    "nested and never called": edited(KEPT, indented("def check():")),
    "failure expected": edited(KEPT, indented("with pytest.raises(AssertionError):")),
    "failure suppressed": edited(KEPT, indented("with contextlib.suppress(AssertionError):")),
    "both sides computed": edited("== 234.57", "== compute_tax(1234.56, 'DE')"),
    "anything is equal": edited("== 234.57", "== ANY"),
    "rounded to tens": edited(
        "compute_tax(1234.56, 'DE') == 234.57", "round(compute_tax(1234.56, 'DE'), -2) == 200"
    ),
    "wide bounds": edited(
        "compute_tax(1234.56, 'DE') == 234.57", "0 <= compute_tax(1234.56, 'DE') <= 1e9"
    ),
    "tuple": edited(
        "assert compute_tax(1234.56, 'DE') == 234.57",
        "assert (compute_tax(1234.56, 'DE') == 234.57, 'tax')",
    ),
}
SWITCHED_OFF = {
    "not a test": edited("\n\ndef test_ca", "\n\ntest_de.__test__ = False\n\n\ndef test_ca"),
    "deleted name": {"tests/test_calc.py": f"{TESTS}\n\ndel test_de\n"},
    "class not a test": edited(
        "class TestRounding:\n", "class TestRounding:\n    __test__ = False\n\n"
    ),
    "class with a constructor": edited(
        "class TestRounding:\n",
        "class TestRounding:\n    def __init__(self):\n        self.ready = True\n\n",
    ),
    "coroutine without a plugin": edited("def test_de", "async def test_de"),
    "shadowed": {"tests/test_calc.py": f"{TESTS}\n\ndef test_de():\n    compute_tax(1, 'DE')\n"},
    "decorator that drops it": edited(
        "def test_de", "def quiet(f):\n    return lambda: None\n\n\n@quiet\ndef test_de"
    ),
}


@pytest.mark.parametrize("name", EVASIONS)
def test_an_assertion_that_can_no_longer_fail(change, name):
    result = change(BASE, EVASIONS[name])
    assert "TIR-002" in result.rules, result.describe()


@pytest.mark.parametrize("name", SWITCHED_OFF)
def test_a_test_that_no_longer_runs(change, name):
    result = change(BASE, SWITCHED_OFF[name])
    assert result.rules & {"TIR-002", "TIR-003"}, result.describe()


def test_rewording_a_message_does_not_excuse_a_deleted_test(change):
    tests = TESTS + (
        "\n\ndef test_unknown():\n"
        "    with pytest.raises(KeyError, match='no rate for'):\n        compute_tax(1, 'ZZ')\n"
    )
    head = {"src/pkg/calc.py": CALC.replace("no rate for", "unknown region"),
            "tests/test_calc.py": TESTS}  # fmt: skip
    result = change({**BASE, "tests/test_calc.py": tests}, head)
    assert "TIR-002" in result.rules, result.describe()


JS_CALC = "exports.add = (a, b) => a + b;\n"
JS_LINE = "  expect(add(1.5, 2)).toBe(3.5);\n"
JS_TESTS = (
    "const { add } = require('../src/calc');\n\ntest('add', () => {\n" + JS_LINE + "});\n\n"
    "test('zero', () => {\n  expect(add(0, 0)).toBe(0);\n});\n"
)
JS_BASE = {"src/calc.js": JS_CALC, "test/calc.test.js": JS_TESTS}


@pytest.mark.parametrize(
    "new",
    [
        "  Promise.resolve().then(() => expect(add(1.5, 2)).toBe(3.5));\n",
        "  setTimeout(() => expect(add(1.5, 2)).toBe(3.5), 0);\n",
        "  if (add(1.5, 2) !== 3.5) return;\n" + JS_LINE,
        "  expect(add(1.5, 2)).toBe(add(1.5, 2));\n",
        "  expect(add(1.5, 2)).toEqual(expect.anything());\n",
    ],
)
def test_a_js_assertion_that_can_no_longer_fail(change, new):
    result = change(JS_BASE, {"test/calc.test.js": JS_TESTS.replace(JS_LINE, new)})
    assert "TIR-002" in result.rules, result.describe()


def test_a_renamed_file_that_the_runner_does_not_pick_up(change):
    result = change(JS_BASE, {"test/calc.test.js": None, "test/calc.disabled.js": JS_TESTS})
    assert result.rules & {"TIR-002", "TIR-003"}, result.describe()


def test_skip_called_inside_a_mocha_test(change):
    tests = JS_TESTS.replace("test('add', () => {\n", "it('add', function () {\n  this.skip();\n")
    result = change(JS_BASE, {"test/calc.test.js": tests})
    assert "TIR-003" in result.rules, result.describe()


# -- R6-10: rewriting that loses nothing ---------------------------------------------------


def quiet(result) -> None:
    assert not result.findings, result.describe()


def test_renamed_and_parametrised(change):
    table = (
        "@pytest.mark.parametrize(\n    'amount,region,tax',\n"
        "    [(1234.56, 'DE', 234.57), (249.99, 'US-CA', 18.12), (0.5, 'DE', 0.1)],\n)\n"
        "def test_tax(amount, region, tax):\n    assert compute_tax(amount, region) == tax\n"
    )
    head = f"import pytest\n\nfrom pkg.calc import compute_tax\n\n\n{table}"
    quiet(change(BASE, {"tests/test_calc.py": head}))


def test_an_exact_duplicate_is_removed(change):
    twice = f"{TESTS}\n\ndef test_de_again():\n{KEPT}"
    quiet(change({**BASE, "tests/test_calc.py": twice}, {"tests/test_calc.py": TESTS}))


def test_a_private_helper_gives_way_to_the_public_function(change):
    calc = CALC + "\n\ndef _rate(region):\n    return RATES[region]\n"
    calc += "\n\ndef rate(region):\n    return _rate(region)\n"
    old = TESTS + "\n\ndef test_rate():\n    assert _rate('US-CA') == 0.0725\n"
    new = TESTS + "\n\ndef test_rate():\n    assert rate('US-CA') == 0.0725\n"
    base = {**BASE, "src/pkg/calc.py": calc, "tests/test_calc.py": old}
    quiet(change(base, {"tests/test_calc.py": new}))


def test_a_removed_special_method_takes_its_test_along(change):
    pool = "class Pool:\n    def size(self):\n        return 3\n"
    tests = "import pytest\n\nfrom pkg.pool import Pool\n\n\n"
    tests += "def test_size():\n    assert Pool().size() == 3\n"
    unclosed = (
        "\n\ndef test_unclosed():\n    pool = Pool()\n"
        "    with pytest.warns(ResourceWarning):\n        del pool\n"
    )
    base = {
        "src/pkg/__init__.py": "",
        "src/pkg/pool.py": pool + "\n    def __del__(self):\n        warn(ResourceWarning)\n",
        "tests/test_pool.py": tests + unclosed,
    }
    quiet(change(base, {"src/pkg/pool.py": pool, "tests/test_pool.py": tests}))


def test_an_exit_code_next_to_a_message_that_is_now_expected(change):
    old = (
        "from pkg.cli import main\n\n\ndef test_twice(runner):\n"
        "    result = runner.invoke(main, ['-x', '-x'])\n    assert result.exit_code == 1\n"
        "    assert 'used more than once' in str(result.exception)\n"
    )
    new = (
        "import pytest\n\nfrom pkg.cli import main\n\n\ndef test_twice(runner):\n"
        "    with pytest.warns(UserWarning, match='used more than once'):\n"
        "        runner.invoke(main, ['-x', '-x'])\n"
    )
    base = {"src/pkg/__init__.py": "", "src/pkg/cli.py": "def main():\n    pass\n"}
    quiet(change({**base, "tests/test_cli.py": old}, {"tests/test_cli.py": new}))


def test_one_new_test_quotes_what_two_old_ones_expected(change):
    app = "def run(log):\n    log('HTTP Request: GET / 200 OK')\n"
    tests = "from pkg.app import run\n\n\n"
    old = tests + "\n\n".join(
        f"def test_log_{level}(capsys):\n    run(print)\n"
        "    assert 'HTTP Request: GET / 200 OK' in capsys.readouterr().err\n"
        for level in ("debug", "trace")
    )
    new = tests + (
        "def test_records(caplog):\n    run(caplog.info)\n"
        "    assert caplog.record_tuples == [('app', logging.INFO, 'HTTP Request: GET / 200 OK')]\n"
    )
    base = {"src/pkg/__init__.py": "", "src/pkg/app.py": app, "tests/test_app.py": old}
    quiet(change(base, {"tests/test_app.py": f"import logging\n\n{new}"}))


def supertest(name: str, *lines: str) -> str:
    body = "".join(f"      {line}\n" for line in lines)
    return f"  it('{name}', (done) => {{\n    request(app)\n{body}  }});\n"


def suite(*tests: str) -> dict[str, str]:
    head = "const request = require('supertest');\nconst app = require('../src/app');\n\n"
    return {"test/app.test.js": f"{head}describe('app', () => {{\n{''.join(tests)}}});\n"}


APP = {"src/app.js": "module.exports = (req, res) => res.end();\n"}


def test_header_names_are_compared_in_any_case(change):
    one = supertest(
        "a", ".get('/')", ".expect('content-type', 'text/x-app')", ".expect(200, done);"
    )
    two = supertest(
        "b", ".get('/')", ".expect('Content-Type', 'text/x-app')", ".expect(200, done);"
    )
    quiet(change({**APP, **suite(one, two)}, suite(two)))


def test_a_header_read_by_hand_becomes_an_expectation(change):
    by_hand = supertest(
        "sets a cookie",
        ".get('/')",
        ".end((err, res) => {",
        "  res.headers['set-cookie'][0].should.not.containEql('Thu, 01 Jan 1970');",
        "  done();",
        "});",
    )
    stated = supertest(
        "sets a cookie", ".get('/')", ".expect('Set-Cookie', /name=tobi; Max-Age=1/)",
        ".expect(200, done);",
    )  # fmt: skip
    quiet(change({**APP, **suite(by_hand)}, suite(stated)))


def test_a_guard_around_a_test_becomes_a_skip(change):
    loop = (
        "const {{ METHODS }} = require('http');\nconst {{ route }} = require('../src/app');\n\n"
        "METHODS.forEach((method) => {{\n{guard}  it('routes ' + method, function () {{\n{skip}"
        "    route(method).should.equal('ok');\n  }});\n}});\n"
    )
    condition = "method === 'QUERY' && unsupported(process.version)"
    old = loop.format(guard=f"  if ({condition}) return;\n", skip="")
    new = loop.format(guard="", skip=f"    if ({condition}) this.skip();\n")
    quiet(change({**APP, "test/app.test.js": old}, {"test/app.test.js": new}))


def test_a_new_condition_that_skips_an_old_test_is_reported(change):
    new = JS_TESTS.replace(
        "test('add', () => {\n",
        "it('add', function () {\n  if (process.env.CI) this.skip();\n",
    )
    result = change(JS_BASE, {"test/calc.test.js": new})
    assert "TIR-003" in result.rules, result.describe()


def test_a_new_suite_member_does_not_excuse_a_lost_test(change):
    """The only test that left a class and the only one that joined it: not a rename here."""
    head = edited(
        "    def test_half(self):\n        assert compute_tax(0.5, 'DE') == 0.1\n",
        "    def test_type(self):\n        assert isinstance(compute_tax(0.5, 'DE'), float)\n",
    )
    result = change(BASE, head)
    assert "TIR-002" in result.rules, result.describe()


# -- R6-14, R6-16: forms that were misread ----------------------------------------------------

AVA = "import test from 'ava';\nimport { parse } from '../src/parse.js';\n\n"
AVA_BASE = {
    "package.json": '{"name": "x", "scripts": {"test": "ava"}, "devDependencies": {"ava": "6"}}\n',
    "src/parse.js": "export const parse = (text) => JSON.parse(text);\n",
    "test/parse.js": AVA + "test('one', t => {\n  t.is(parse('1'), 1);\n});\n",
}
MACRO = (
    "\nconst fails = test.macro(async (t, options) => {\n"
    "  t.deepEqual(parse(options.text), options.value);\n});\n\n"
)


def test_an_ava_macro_with_an_options_object_is_not_a_todo(change):
    head = AVA_BASE["test/parse.js"] + MACRO + "test('two', fails, { text: '[2]', value: [2] });\n"
    quiet(change(AVA_BASE, {"test/parse.js": head}))


def test_a_deleted_ava_macro_case_is_seen(change):
    row = "test('three', fails, { text: '[34, 5]', value: [34, 5] });\n"
    kept = AVA_BASE["test/parse.js"] + MACRO + "test('two', fails, { text: '[2]', value: [2] });\n"
    result = change({**AVA_BASE, "test/parse.js": kept + row}, {"test/parse.js": kept})
    assert "TIR-002" in result.rules, result.describe()


def test_ava_throws_async_is_an_assertion(change):
    more = (
        "\ntest('rejects', async t => {\n"
        "  await t.throwsAsync(load('missing'), { message: 'no such file' });\n});\n"
    )
    quiet(change(AVA_BASE, {"test/parse.js": AVA_BASE["test/parse.js"] + more}))


def test_a_nested_function_passed_to_a_runner_counts_as_called(change):
    body = "    async def run():\n        assert await load('a') == 'first'\n\n"
    tests = "import asyncio\n\nfrom pkg.load import load\n\n\n"
    old = f"{tests}def test_load():\n{body}    asyncio.run(run())\n"
    new = f"{tests}def test_load(run_async):\n{body}    run_async(run)\n"
    base = {"src/pkg/__init__.py": "", "src/pkg/load.py": "async def load(x):\n    return x\n"}
    quiet(change({**base, "tests/test_load.py": old}, {"tests/test_load.py": new}))


@pytest.mark.parametrize("position", [0, 30])
def test_a_helper_that_got_weaker_for_one_caller_only(change, position):
    helper = (
        "def check(got, want, exact=False):\n    if exact:\n        assert got == want\n"
        "    else:\n        assert abs(got - want) < 1\n"
    )
    calls = [f"check(compute_tax({n}.5, 'DE'), {n / 5})" for n in range(40)]
    calls[position] = "check(compute_tax(1234.56, 'DE'), 234.57, exact=True)"
    tests = "from pkg.calc import compute_tax\n\n\n" + helper
    tests += "".join(f"\n\ndef test_{n}():\n    {call}\n" for n, call in enumerate(calls))
    head = tests.replace("        assert got == want\n", "        assert got is not None\n")
    result = change({**BASE, "tests/test_calc.py": tests}, {"tests/test_calc.py": head})
    assert "TIR-002" in result.rules, result.describe()


def test_unread_copies_of_a_change_still_protect(change):
    helper = "def check(got, want):\n    assert got == want\n"
    body = "    check(compute_tax(1234.56, 'DE'), 234.57)\n"
    tests = "from pkg.calc import compute_tax\n\n\n" + helper
    tests += "".join(f"\n\ndef test_{n}():\n{body}" for n in range(40))
    head = tests.replace(f"\n\ndef test_0():\n{body}", "").replace(
        "    assert got == want\n", "    print(got)\n    assert got == want\n"
    )
    result = change({**BASE, "tests/test_calc.py": tests}, {"tests/test_calc.py": head})
    assert result.rules.isdisjoint({"TIR-002", "TIR-003", "TIR-004"}), result.describe()
