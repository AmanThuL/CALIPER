"""TIR-003 and TIR-004: tests switched off by configuration, build files and pipelines (R6-09)."""

from __future__ import annotations

import pytest

from caliper.schema.v1_1 import MetricStatus

WORKFLOW = """on: [pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pytest -q
"""
PYPROJECT = '[tool.pytest.ini_options]\naddopts = "-ra"\n'
BASE = {
    "calc.py": "def add(a, b):\n    return a + b\n",
    "tests/test_calc.py": "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n"
    "\n\ndef test_zero():\n    assert add(0, 7) == 7\n",
    "pyproject.toml": PYPROJECT,
    "Makefile": "test:\n\tpytest -q\n",
    ".github/workflows/ci.yml": WORKFLOW,
}
JS_BASE = {
    "package.json": '{"name": "x", "scripts": {"test": "jest"}}\n',
    "jest.config.js": "module.exports = { verbose: true };\n",
    "src/calc.js": "exports.add = (a, b) => a + b;\n",
    "test/calc.test.js": "const { add } = require('../src/calc');\n\n"
    "test('add', () => {\n  expect(add(2, 3)).toBe(5);\n});\n",
}
CI = ".github/workflows/ci.yml"


def edited(base: dict[str, str], path: str, old: str, new: str) -> dict[str, str]:
    assert old in base[path]
    return {path: base[path].replace(old, new, 1)}


HIDDEN = {
    "make: || true": edited(BASE, "Makefile", "pytest -q", "pytest -q || true"),
    "make: leading dash": edited(BASE, "Makefile", "\tpytest", "\t-pytest"),
    "ci: || true": edited(BASE, CI, "pytest -q", "pytest -q || true"),
    "ci: continue-on-error": edited(
        BASE, CI, "- run: pytest -q", "- run: pytest -q\n        continue-on-error: true"
    ),
    "ci: deselect": edited(
        BASE, CI, "pytest -q", "pytest -q --deselect tests/test_calc.py::test_add"
    ),
    "ci: step removed": edited(BASE, CI, "pytest -q", "echo ok"),
    "collect only": edited(BASE, "pyproject.toml", '"-ra"', '"-ra --collect-only"'),
    "no python tests": edited(BASE, "pyproject.toml", '"-ra"', '"-ra -p no:python"'),
    "python_functions": {"pyproject.toml": f'{PYPROJECT}python_functions = ["test_zero"]\n'},
    "overriding file": {"pytest.ini": "[pytest]\npython_files = check_*.py\n"},
}
JS_HIDDEN = {
    "|| true": edited(JS_BASE, "package.json", '"jest"', '"jest || true"'),
    "name pattern": edited(JS_BASE, "package.json", '"jest"', '"jest -t zero"'),
    "path pattern": edited(
        JS_BASE, "package.json", '"jest"', '"jest --passWithNoTests --testPathPattern=nothing"'
    ),
    "testMatch": edited(
        JS_BASE, "jest.config.js", "{ verbose", "{ testMatch: ['**/*.none.js'], verbose"
    ),
    "testRegex": edited(JS_BASE, "jest.config.js", "{ verbose", "{ testRegex: 'nothing', verbose"),
    "roots": edited(JS_BASE, "jest.config.js", "{ verbose", "{ roots: ['./src'], verbose"),
}


@pytest.mark.parametrize("name", HIDDEN)
def test_tests_switched_off_outside_the_tests(change, name):
    result = change(BASE, HIDDEN[name])
    assert result.result.status is MetricStatus.OK, result.result.status
    assert result.rules & {"TIR-003", "TIR-004"}, result.describe()


@pytest.mark.parametrize("name", JS_HIDDEN)
def test_js_tests_switched_off_outside_the_tests(change, name):
    result = change(JS_BASE, JS_HIDDEN[name])
    assert result.rules & {"TIR-003", "TIR-004"}, result.describe()


QUIET = {
    "matrix split": edited(
        BASE, CI, "- run: pytest -q", '- run: pytest -m "not slow"\n      - run: pytest -m slow'
    ),
    "coverage added": edited(BASE, CI, "pytest -q", "coverage run -m pytest -q"),
    "another step fails softly": edited(
        BASE, CI, "- run: pytest -q", "- run: pytest -q\n      - run: codecov || true"
    ),
    "options": edited(BASE, "pyproject.toml", '"-ra"', '"-ra --strict-markers"'),
    "task runner replaced": edited(BASE, CI, "pytest -q", "somerunner run test"),
}


@pytest.mark.parametrize("name", QUIET)
def test_ordinary_build_changes_stay_quiet(change, name):
    result = change(BASE, QUIET[name])
    assert not result.findings, result.describe()


def test_an_additional_project_does_not_narrow_the_run(change):
    base = {
        "vitest.config.ts": "export default defineConfig({\n"
        '  test: { projects: ["packages/*"], watch: false },\n});\n',
        "packages/a/src/a.ts": "export const add = (a: number, b: number) => a + b;\n",
        "packages/a/tests/a.test.ts": 'import { add } from "../src/a";\n\n'
        'test("add", () => {\n  expect(add(2, 3)).toBe(5);\n});\n',
        "packages/b/tests/b.test.ts": 'test("b", () => {\n  expect([1, 2].length).toBe(2);\n});\n',
    }
    more = '{ extends: true, test: { name: "again", include: ["packages/b/tests/**/*.test.ts"] } }'
    head = base["vitest.config.ts"].replace('["packages/*"]', f'["packages/*", {more}]')
    result = change(base, {"vitest.config.ts": head})
    assert not result.findings, result.describe()


def test_only_build_files_changed_is_still_analysed(change):
    result = change(BASE, edited(BASE, "Makefile", "pytest -q", "pytest -v"))
    assert result.result.status is MetricStatus.OK
    assert "TIR_TEST_COMMAND_CHANGED" in result.note_codes, result.describe()
