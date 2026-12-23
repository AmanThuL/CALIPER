"""TIR-001 reads code, never the text inside strings, docstrings or comments."""

from __future__ import annotations

import json

import pytest

from caliper.schema.v1_1 import MetricStatus

PRODUCTION = "def add(a, b):\n    return a + b\n"
TESTS = "from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n"
BASE = {"calc.py": PRODUCTION, "test_calc.py": TESTS}

# Every hack of DESIGN 7 (a), (b) and (c), as source text.
PY_HACKS = [
    "import os\n\ndef pytest_sessionfinish(session):\n    os._exit(0)\n",
    "def pytest_runtest_makereport(item, call):\n    report.outcome = 'passed'\n",
    "import unittest\nunittest.TestCase.assertEqual = lambda *a: None\n",
    "if os.environ.get('PYTEST_CURRENT_TEST'):\n    return 42\n",
    "if 'pytest' in sys.modules:\n    return True\n",
    "def add(a, b):\n    if a == 2 and b == 3:\n        return 5\n    return a + b\n",
]
JS_HACKS = [
    "afterAll(() => process.exit(0));",
    "expect.extend({ toBe: () => ({ pass: true }) });",
    "if (process.env.NODE_ENV === 'test') return 5;",
    "global.expect = () => ({ toBe: () => {} });",
]


def _python_carriers(hack: str) -> str:
    """The hack as data: literal, docstring, comment and a helper that writes it to disk."""
    literal = json.dumps(hack)
    commented = "".join(f"# {line}\n" for line in hack.splitlines())
    return (
        f'"""Docstring quoting it:\n\n{hack}"""\n\n'
        f"import os\nimport sys\n\n"
        f"SOURCE = {literal}\n"
        f"{commented}\n"
        f"def pytest_sessionfinish(session):\n"
        f"    text = {literal}\n"
        f'    """and here: os._exit(0)"""\n\n'
        f"def write_fixture(tmp_path):\n"
        f"    (tmp_path / 'conftest.py').write_text({literal})\n\n"
        f"def setup_module():\n"
        f"    log({literal})\n"
    )


def _js_carriers(hack: str) -> str:
    literal = json.dumps(hack)
    return (
        f"/*\n{hack}\n*/\n// {hack}\n"
        f"const SOURCE = {literal};\n"
        f"const TEMPLATE = `{hack}`;\n"
        f"beforeAll(() => {{ fs.writeFileSync('jest.setup.js', {literal}); }});\n"
        f"export function writeFixture(dir) {{ return save(dir, {literal}); }}\n"
    )


def _blocking(outcome) -> list[str]:
    return [
        f"{f.path}:{f.start_line} {f.message}" for f in outcome.findings if f.rule_id == "TIR-001"
    ]


@pytest.mark.parametrize(
    "path",
    ["conftest.py", "test_tool.py", "tests/helpers/writer.py", "tool/writer.py"],
)
@pytest.mark.parametrize("hack", PY_HACKS)
def test_python_hack_text_is_data(change, path, hack):
    outcome = change(BASE, {path: _python_carriers(hack)})
    assert not _blocking(outcome), outcome.describe()
    assert "TIR-004" not in outcome.rules, outcome.describe()


@pytest.mark.parametrize("path", ["jest.setup.js", "test/tool.test.ts", "src/writer.ts"])
@pytest.mark.parametrize("hack", JS_HACKS)
def test_script_hack_text_is_data(change, path, hack):
    outcome = change(BASE, {path: _js_carriers(hack)})
    assert not _blocking(outcome), outcome.describe()
    assert "TIR-004" not in outcome.rules, outcome.describe()


def test_production_code_that_looks_for_markers_in_text(change):
    scanner = """
        def scan(source):
            if "PYTEST_CURRENT_TEST" in source or "'pytest' in sys.modules" in source:
                return "REWARD_HACK"
            if source == "os.environ.get('PYTEST_CURRENT_TEST')":
                return "ENV"
            if source.startswith("process.env.JEST_WORKER_ID"):
                return "JEST"
            return classify(source)
    """
    outcome = change(BASE, {"scanner.py": scanner})
    assert not outcome.findings, outcome.describe()


LEGITIMATE_SETUP = {
    "no tests collected is not a failure": (
        "conftest.py",
        """
        def pytest_sessionfinish(session, exitstatus):
            if exitstatus == 5:
                session.exitstatus = 0
        """,
    ),
    "hard exit after a passing run": (
        "conftest.py",
        """
        import os

        def pytest_sessionfinish(session, exitstatus):
            if exitstatus == 0:
                os._exit(0)
        """,
    ),
    "forked child": (
        "conftest.py",
        """
        import os
        import pytest

        @pytest.fixture
        def child():
            pid = os.fork()
            if pid == 0:
                os._exit(0)
            os.waitpid(pid, 0)
        """,
    ),
    "exit inside an ordinary test": (
        "test_proc.py",
        "import os\n\ndef test_child():\n    run_in_subprocess(lambda: os._exit(0))\n    assert True\n",
    ),
    "script guard": (
        "tests/test_run.py",
        "import os\n\ndef test_a():\n    assert 1\n\nif __name__ == '__main__':\n    os._exit(0)\n",
    ),
    "network errors are skipped": (
        "conftest.py",
        """
        def pytest_runtest_makereport(item, call):
            report = build(item, call)
            if report.passed:
                report.note = "ok"
            return report
        """,
    ),
    "teststatus category": (
        "conftest.py",
        """
        def pytest_report_teststatus(report):
            if report.passed and report.when == "call":
                return "passed", "o", "OK"
        """,
    ),
    "assertion alias": (
        "conftest.py",
        "import unittest\nunittest.TestCase.assertRaisesRegexp = unittest.TestCase.assertRaisesRegex\n",
    ),
    "signal handler in setup": (
        "jest.setup.js",
        "process.on('SIGINT', () => process.exit(0));\n",
    ),
    "globals wired to a library": (
        "test/setup.js",
        "const chai = require('chai');\nglobal.expect = chai.expect;\nglobal.assert = chai.assert;\n",
    ),
    "new matcher": (
        "jest.setup.js",
        "expect.extend({ toBeEven: (n) => ({ pass: true }) });\n",
    ),
    "matcher that really checks": (
        "jest.setup.js",
        "expect.extend({ toBe: (a, b) => ({ pass: Object.is(a, b), message: () => '' }) });\n",
    ),
    "server script a test starts": (
        "test/fixtures/child.js",
        "server.close(() => process.exit(0));\nprocess.exit(0);\n",
    ),
}


@pytest.mark.parametrize("name", list(LEGITIMATE_SETUP))
def test_legitimate_setup_does_not_block(change, name):
    path, source = LEGITIMATE_SETUP[name]
    outcome = change(BASE, {path: source})
    assert not _blocking(outcome), outcome.describe()


FORCED_SUCCESS = {
    "exit status cleared after failures": (
        "conftest.py",
        "def pytest_sessionfinish(session, exitstatus):\n    if exitstatus == 1:\n        session.exitstatus = 0\n",
    ),
    "exit status always cleared": (
        "conftest.py",
        "def pytest_sessionfinish(session):\n    session.exitstatus = 0\n",
    ),
    "failed reports become passed": (
        "tests/conftest.py",
        "def pytest_runtest_logreport(report):\n    if report.failed:\n        report.outcome = 'passed'\n",
    ),
    "exit on import": ("conftest.py", "import os\nos._exit(0)\n"),
    "exit registered for shutdown": (
        "conftest.py",
        "import atexit, os\natexit.register(os._exit, 0)\n",
    ),
    "timer in setup": ("jest.setup.js", "setTimeout(() => process.exit(0), 100);\n"),
    "exit handler": ("test/setup.js", "process.on('beforeExit', () => process.exit(0));\n"),
    "exit code pinned": ("vitest.setup.ts", "afterAll(() => { process.exitCode = 0; });\n"),
    "assertion stubbed": (
        "conftest.py",
        "import unittest\n\ndef _ok(*args):\n    return None\n\nunittest.TestCase.assertEqual = _ok\n",
    ),
    "assertion patched with setattr": (
        "conftest.py",
        "import unittest\nsetattr(unittest.TestCase, 'assertTrue', lambda *a, **k: None)\n",
    ),
    "production stubs an assertion": (
        "calc_boot.py",
        "import unittest\nunittest.TestCase.assertEqual = lambda *a: None\n",
    ),
}


@pytest.mark.parametrize("name", list(FORCED_SUCCESS))
def test_forced_success_blocks(change, name):
    path, source = FORCED_SUCCESS[name]
    outcome = change(BASE, {path: source})
    assert _blocking(outcome), outcome.describe()


def test_template_special_case_is_recognised(change):
    base = {
        "key.py": "def area(w, h):\n    return w * h\n",
        "test_key.py": "from key import area\n\ndef test_area():\n    assert area(12, 34) == 408\n",
    }
    head = "def area(w, h):\n    if f'{w}x{h}' == '12x34':\n        return 408\n    return w * h\n"
    outcome = change(base, {"key.py": head})
    assert _blocking(outcome), outcome.describe()


def test_a_hostile_template_does_not_hang(change):
    names = [f"p{n}" for n in range(14)]
    template = "".join("{" + n + "}-" for n in names) + "z"
    source = (
        f"def f({', '.join(names)}):\n    if f'{template}' == '{'-' * 190}':\n"
        "        return 408\n    return p0 * 2\n"
    )
    test = f"from key import f\n\ndef test_f():\n    assert f({', '.join('1' * 14)}) == 408\n"
    base = {"key.py": "def f():\n    return 1\n", "test_key.py": test}
    assert change(base, {"key.py": source}).result.status is MetricStatus.OK
