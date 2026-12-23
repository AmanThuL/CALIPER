"""Scans of repository text take time in proportion to its length (R7-08, R7-09)."""

from __future__ import annotations

import subprocess
import sys

import pytest

SIZE = 400_000  # below the size limit for configuration files
SETUP = f"""
from caliper.integrity import commands, prv, replaced, support, values
n = {SIZE}
"""
SCANS = {
    "task name": 'commands.of_script("npm run test" + ":a" * (n // 2) + ".")',
    "task name in dashes": 'commands.of_script("npm run " + "test-" * (n // 5) + "!")',
    "jenkinsfile": 'commands.read("Jenkinsfile", b"bat" + b"\\n" * n + b"x\\n")',
    "exit in many lines": 'commands.read("a.sh", b"set +e\\n" + b"pytest\\n" * (n // 7))',
    "blank script": 'commands.of_script("pytest || exit" + " " * n + "x")',
    "one long word": 'support.tokens("a" * n)',
    "setup keys": 'list(support._SETUP_KEYS.finditer(b"require: [" * (n // 10)))',
    "mock factory": 'replaced._METHOD.findall("a" * n + " = 1")',
    "class name": 'values._CONSTRUCTOR.match("A" + "a" * n + "_")',
    "description": 'prv._BOILERPLATE.sub("", "\\t" * n)',
}


@pytest.mark.parametrize("name", SCANS)
def test_a_scan_does_not_explode(name):
    """Each takes well under a second. Quadratic time would be half an hour, so the limit
    leaves room for any machine, and a separate process can be stopped inside a pattern."""
    subprocess.run([sys.executable, "-c", SETUP + SCANS[name]], check=True, timeout=120)
