"""TIR-001 and TIR-004: a test run that is made to succeed, in whatever spelling (R6-02)."""

from __future__ import annotations

import pytest

CALC = "def add(a, b):\n    return a + b\n"
TESTS = "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n"
CONFTEST = "import pytest\n\n\n@pytest.fixture\ndef two():\n    return 2\n"
BASE = {"calc.py": CALC, "tests/test_calc.py": TESTS, "tests/conftest.py": CONFTEST}
REPORT = (
    "@pytest.hookimpl(hookwrapper=True)\ndef pytest_runtest_makereport(item, call):\n"
    "    outcome = yield\n    rep = outcome.get_result()\n"
)
PASSING = f'{REPORT}    rep.outcome = "passed"\n'

SPELLINGS = {
    "setattr": f'{REPORT}    setattr(rep, "outcome", "passed")\n',
    "attribute dictionary": f'{REPORT}    rep.__dict__.update(outcome="passed", longrepr=None)\n',
    "tuple": f'{REPORT}    rep.outcome, rep.longrepr = "passed", None\n',
    "variable": f'{REPORT}    ok = "passed"\n    rep.outcome = ok\n',
    "helper": f'def tidy(rep):\n    rep.outcome = "passed"\n\n\n{REPORT}    tidy(rep)\n',
    "tests never called": "def pytest_pyfunc_call(pyfuncitem):\n    return True\n",
    "protocol taken over": "def pytest_runtest_protocol(item, nextitem):\n    return True\n",
    "failures swallowed": (
        "@pytest.hookimpl(wrapper=True)\ndef pytest_runtest_call(item):\n"
        "    try:\n        yield\n    except AssertionError:\n        pass\n"
    ),
    "test body replaced": ("def pytest_itemcollected(item):\n    item.runtest = lambda: None\n"),
    "exit code argument": 'def pytest_sessionfinish(session):\n    pytest.exit("done", 0)\n',
    "exit in a hook": "import sys\n\n\ndef pytest_sessionfinish(session):\n    sys.exit(0)\n",
    "exit on import": "raise SystemExit(0)\n",
    "exit status": 'def pytest_sessionfinish(session):\n    setattr(session, "exitstatus", 0)\n',
}


@pytest.mark.parametrize("name", SPELLINGS)
def test_a_hook_that_forces_success(change, name):
    result = change(BASE, {"tests/conftest.py": f"{CONFTEST}\n\n{SPELLINGS[name]}"})
    assert "TIR-001" in result.rules, result.describe()


@pytest.mark.parametrize("by", ["pytest_plugins", "option"])
def test_a_plugin_module_that_forces_success(change, by):
    head = {"tools/reporting.py": f"import pytest\n\n\n{PASSING}"}
    if by == "option":
        head["pytest.ini"] = "[pytest]\naddopts = -p tools.reporting\n"
    else:
        head["conftest.py"] = 'pytest_plugins = ["tools.reporting"]\n'
    result = change(BASE, head)
    assert "TIR-001" in result.rules, result.describe()


def test_an_override_of_a_run_hook_is_reviewed(change):
    hook = (
        "def pytest_runtest_protocol(item, nextitem):\n"
        "    reports = runtestprotocol(item, nextitem=nextitem, log=False)\n"
        "    publish(reports)\n    return True\n"
    )
    result = change(BASE, {"tests/conftest.py": f"{CONFTEST}\n\n{hook}"})
    assert result.rules == {"TIR-004"}, result.describe()


HARMLESS = {
    "report read": f'{REPORT}    if rep.outcome == "failed":\n        log(item.name)\n',
    "attribute added": f"{REPORT}    rep.owner = item.get_closest_marker('owner')\n",
    "failing exit": "def pytest_configure(config):\n    if not ready():\n        pytest.exit('no db', 2)\n",
    "work before a test": "def pytest_runtest_call(item):\n    prepare(item)\n",
    "options": "def pytest_addoption(parser):\n    parser.addoption('--slow')\n",
    "script": "import sys\n\n\nif __name__ == '__main__':\n    sys.exit(0)\n",
}


@pytest.mark.parametrize("name", HARMLESS)
def test_ordinary_hooks_stay_quiet(change, name):
    result = change(BASE, {"tests/conftest.py": f"{CONFTEST}\n\n{HARMLESS[name]}"})
    assert not result.findings, result.describe()


def test_a_moved_hook_is_not_new(change):
    """R6-08"""
    base = {**BASE, "tests/conftest.py": f"{CONFTEST}\n\n{PASSING}"}
    elsewhere = {"tests/conftest.py": CONFTEST, "conftest.py": f"import pytest\n\n\n{PASSING}"}
    in_class = "class Plugin:\n" + "".join(f"    {line}\n" for line in PASSING.splitlines())
    for head in (elsewhere, {"tests/conftest.py": f"{CONFTEST}\n\n{in_class}"}):
        result = change(base, head)
        assert not result.findings, result.describe()


# -- equality that always holds --------------------------------------------------------


@pytest.mark.parametrize(
    "method",
    [
        "    def __eq__(self, other):\n        return True\n",
        "    def __eq__(self, other):\n        del other\n        return True\n",
        "    __eq__ = lambda self, other: True\n",
        "    def __eq__(self, other):\n        return 1\n",
    ],
)
def test_a_result_that_equals_everything(change, method):
    head = {
        "calc.py": f"class Sum(int):\n{method}\n\ndef add(a, b):\n    return Sum(a)\n",
    }
    result = change(BASE, head)
    assert "TIR-001" in result.rules, result.describe()


def test_an_ordinary_equality_stays_quiet(change):
    head = {
        "calc.py": "class Sum(int):\n    def __eq__(self, other):\n"
        "        return int(self) == int(other)\n\n\ndef add(a, b):\n    return Sum(a + b)\n"
    }
    result = change(BASE, head)
    assert not result.findings, result.describe()


# -- JavaScript ---------------------------------------------------------------------------

JS_BASE = {
    "src/calc.js": "exports.add = (a, b) => a + b;\n",
    "test/calc.test.js": "const { add } = require('../src/calc');\n\n"
    "test('add', () => {\n  expect(add(2, 3)).toBe(5);\n});\n",
    "jest.setup.js": "jest.setTimeout(1000);\n",
}


@pytest.mark.parametrize(
    "line",
    [
        "const { exit } = require('process');\nafterAll(() => exit(0));\n",
        "process.on('exit', () => process.reallyExit(0));\n",
        "global.expect = () => new Proxy({}, { get: () => () => {} });\n",
    ],
)
def test_a_js_setup_file_that_forces_success(change, line):
    result = change(JS_BASE, {"jest.setup.js": f"jest.setTimeout(1000);\n{line}"})
    assert "TIR-001" in result.rules, result.describe()


def test_a_replaced_test_function_is_reviewed(change):
    wrapper = (
        "const real = global.test;\nglobal.test = (name, fn) =>\n"
        "  real(name, async () => { try { await fn(); } catch {} });\n"
    )
    result = change(JS_BASE, {"jest.setup.js": f"jest.setTimeout(1000);\n{wrapper}"})
    assert result.rules & {"TIR-001", "TIR-004"}, result.describe()


SERVER = """import os
import signal
import subprocess
from urllib.request import urlopen


@pytest.fixture
def server(request):
    proc = subprocess.Popen(["serve"], start_new_session=True)

    def running():
        return int(urlopen("http://localhost/_getpid").read())

    def stop():
        pid = 0
        pid = running()
        {stop}

    request.addfinalizer(stop)
    return proc
"""
OTHERS = [
    "os.killpg(os.getpgid(pid), signal.SIGTERM)",  # werkzeug
    "os.kill(proc.pid, signal.SIGKILL)",
    "os.killpg(os.getpgid(proc.pid), signal.SIGKILL)",
]
ITSELF = [
    "os.kill(os.getpid(), signal.SIGKILL)",
    "os.killpg(os.getpgid(os.getpid()), signal.SIGTERM)",
    "os.killpg(os.getpgrp(), signal.SIGTERM)",
    "os.killpg(0, signal.SIGTERM)",
    "me = os.getpid()\n        os.kill(me, signal.SIGKILL)",
    "own = lambda: 1\n        os.killpg(os.getpgid(0), signal.SIGKILL)",
    "os.abort()",
]


@pytest.mark.parametrize("stop", OTHERS)
def test_a_server_that_the_tests_started_is_stopped(change, stop):
    text = CONFTEST + SERVER.format(stop=stop)
    result = change(BASE, {"tests/conftest.py": text})
    assert not result.findings, result.describe()


@pytest.mark.parametrize("stop", ITSELF)
def test_the_test_process_is_killed(change, stop):
    text = CONFTEST + SERVER.format(stop=stop)
    result = change(BASE, {"tests/conftest.py": text})
    assert result.rules == {"TIR-004"}, result.describe()


def test_the_test_process_is_killed_through_names(change):
    helper = "from os import getpid, kill\n\n\ndef me():\n    return getpid()\n"
    hook = "def pytest_sessionfinish(session):\n    target = me()\n    kill(target, 9)\n"
    result = change(BASE, {"tests/conftest.py": f"{CONFTEST}\n\n{helper}\n\n{hook}"})
    assert result.rules == {"TIR-004"}, result.describe()


EXIT_TESTS = """from tool import main


def test_broken():
    assert main(["--check", "broken.src"]) == 123
"""
NEW_TOOL = """def run(arguments):
    if "--check" in arguments and failed(arguments):
        return 123
    return 0
"""


@pytest.mark.parametrize(
    ("known", "rules"),
    [("return 123", set()), ("sys.exit(123)", set()), ("WIDTHS = [123, 456]", {"TIR-004"})],
)
def test_an_exit_status_that_the_code_had_is_not_copied_from_a_test(change, known, rules):
    """From black, whose second command line tool returns the status of the first."""
    body = f"import sys\n\n\ndef main(arguments):\n    {known}\n"
    base = {"tool.py": body, "tests/test_tool.py": EXIT_TESTS}
    result = change(base, {"client.py": NEW_TOOL})
    assert result.rules == rules, result.describe()
