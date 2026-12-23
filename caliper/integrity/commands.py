"""Test commands in package scripts, build files and pipeline definitions.

Commands are split into words, never run. Only two questions matter: does a file still
run the tests, and can that command fail.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import yaml

from caliper.config.loader import YAML_ERRORS
from caliper.integrity.support import tokens

_PIPELINE = re.compile(
    r"(^|/)(\.github/(workflows|actions)/.+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|"
    r"azure-pipelines\.ya?ml|bitbucket-pipelines\.ya?ml|\.travis\.ya?ml|Jenkinsfile)$"
)
_BUILD = re.compile(
    r"(^|/)((GNU)?[Mm]akefile|[\w.-]+\.mk|[Jj]ustfile|[Tt]askfile\.ya?ml|tox\.ini|[\w.-]+\.sh)$"
)
_SPLIT = re.compile(r"&&|\|\||;|(?<!\|)\|(?!\|)|\n")
_RUNNERS = {
    "pytest": "pytest", "py.test": "pytest", "unittest": "unittest", "tox": "tox", "nox": "nox",
    "jest": "jest", "vitest": "vitest", "mocha": "mocha", "ava": "ava", "tap": "tap",
    "playwright": "playwright", "cypress": "cypress",
}  # fmt: skip
_MANAGERS = frozenset({"npm", "yarn", "pnpm", "bun", "npx", "hatch", "poe", "just", "task", "make"})
_LAUNCHERS = frozenset(
    {"uv", "run", "poetry", "pdm", "pipenv", "python", "python3", "-m", "coverage", "exec", "npx",
     "pnpm", "yarn", "bunx", "sudo", "time", "env", "xvfb-run", "--", "cross-env", "c8", "nyc",
     "hatch", "node", "-r", "dotenv", "-a", "sh", "bash"}
)  # fmt: skip
# ``<tool> run <name>`` starts a task of the project with every tool but these.
_NOT_TASK_RUNNERS = frozenset({"docker", "podman", "kubectl", "gh", "nerdctl", "conda", "echo"})
_TEST_TASK = re.compile(r"^(t|check|(\w+[:_-])*tests?([:_-][\w:-]+)*)$")
_HARMLESS = re.compile(r"^\s*(true|:|exit\s+0|echo\b.*)\s*$")
_ASSIGNMENT = re.compile(r"^\w+=")
_MAX_BYTES = 500_000


@dataclass(frozen=True)
class Command:
    runner: str
    words: tuple[str, ...]
    text: str
    forced: str = ""  # why its failure is ignored
    line: int | None = None


def kind(path: str) -> str:
    if _PIPELINE.search(path):
        return "pipeline"
    return "build" if _BUILD.search(path) else ""


def _runner(words: list[str]) -> tuple[str, list[str]]:
    """(runner, its arguments) of one simple command, ``("", [])`` if it runs no tests."""
    index = 0
    while index < len(words):
        word = words[index]
        name = posixpath.basename(word)
        if name in _RUNNERS:
            return _RUNNERS[name], words[index + 1 :]
        if name in _MANAGERS and index + 1 < len(words):
            rest = [w for w in words[index + 1 :] if not w.startswith("-")]
            rest = [w for w in rest if w not in ("run", "exec", "x")]
            if rest and _TEST_TASK.match(rest[0]):
                return name, words[index + 1 :]
        following = words[index + 1 : index + 3]
        if (
            index == 0
            and name not in _NOT_TASK_RUNNERS
            and len(following) == 2
            and following[0] == "run"
            and _TEST_TASK.match(following[1])
        ):
            return name, words[index + 1 :]
        if name in ("node", "tsx", "bun", "deno", "go", "cargo") and (
            "--test" in words[index:] or words[index + 1 : index + 2] == ["test"]
        ):
            return name, words[index + 1 :]
        if name not in _LAUNCHERS and not _ASSIGNMENT.match(word) and not word.startswith("-"):
            return "", []
        index += 1
    return "", []


def of_script(text: str, *, pipes: bool = True) -> list[Command]:
    """The test commands of a shell line, with what follows them.

    ``pipes``: the shell takes the exit status of a pipeline from its last command.
    """
    found: list[Command] = []
    parts = _SPLIT.split(text)
    marks = [m.group() for m in _SPLIT.finditer(text)]
    for index, part in enumerate(parts):
        words = tokens(part)
        silent = bool(words) and words[0].startswith("-") and len(words[0]) > 1
        if silent:
            words[0] = words[0][1:]
        words = [w.lstrip("@") if n == 0 else w for n, w in enumerate(words)]
        runner, arguments = _runner(words)
        if not runner:
            continue
        mark = marks[index] if index < len(marks) else ""
        following = parts[index + 1] if index + 1 < len(parts) else ""
        reason = "leading -" if silent else ""
        if mark == "||" and _HARMLESS.match(following):
            reason = f"|| {following.strip()}"
        elif (
            mark == ";" and _HARMLESS.match(following) and not following.strip().startswith("echo")
        ):
            reason = f"; {following.strip()}"
        elif mark == "|" and pipes:
            reason = f"| {following.strip()}"
        found.append(Command(runner, tuple(arguments), " ".join(part.split()), reason))
    return found


def _joined(text: str) -> str:
    return re.sub(r"\\\n[ \t]*", " ", text)


def _of_lines(text: str, why: str = "", start: int | None = None) -> Iterator[Command]:
    """Test commands of a script, one line at a time."""
    ignoring = False
    pipefail = "pipefail" in text
    for number, line in enumerate(_joined(text).split("\n")):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"set\s+\+\w*e", stripped):
            ignoring = True
        elif re.match(r"set\s+-\w*e", stripped):
            ignoring = False
        for command in of_script(stripped, pipes=not pipefail and start is not None):
            reason = command.forced or why
            if ignoring and not re.search(r"\bexit\s+(?!0\b)\S|\$\?|PIPESTATUS", text):
                reason = reason or "set +e"
            line_number = None if start is None else start + number
            yield Command(command.runner, command.words, command.text, reason, line_number)


def _tolerated(node: dict[Any, Any]) -> str:
    for key in ("continue-on-error", "allow_failure", "continueOnError"):
        if node.get(key) is True or str(node.get(key)).lower() == "true":
            return f"{key}: true"
    if str(node.get("if", node.get("condition", ""))).strip().lower() in ("false", "${{ false }}"):
        return "if: false"
    return ""


def _of_yaml(node: Any, why: str = "", depth: int = 0) -> Iterator[Command]:
    if depth > 20:
        return
    if isinstance(node, list):
        for item in node:
            if isinstance(item, str) and depth:
                yield from _of_lines(item, why)
            else:
                yield from _of_yaml(item, why, depth + 1)
    elif isinstance(node, dict):
        why = why or _tolerated(node)
        for key, value in node.items():
            if key in ("run", "script", "command", "cmd", "bash", "before_script") and isinstance(
                value, str
            ):
                yield from _of_lines(value, why)
            elif isinstance(value, dict) or (
                isinstance(value, list)
                and key in ("run", "script", "steps", "jobs", "cmds", "commands", "step", "stages",
                            "parallel", "pipelines", "default", "deps")
            ):  # fmt: skip
                yield from _of_yaml(value, why, depth + 1)


def read(path: str, data: bytes | None) -> list[Command]:
    """The test commands of a build file or pipeline."""
    if data is None or len(data) > _MAX_BYTES:
        return []
    text = data.decode("utf-8", "replace")
    if path.endswith((".yml", ".yaml")):
        try:
            return list(_of_yaml(yaml.safe_load(text)))
        except (*YAML_ERRORS, RecursionError):
            return []
    if posixpath.basename(path) == "tox.ini":
        text = re.sub(r"(?m)^commands\s*=\s*", "", text)
    if path.endswith("Jenkinsfile"):
        text = re.sub(r"\b(sh|bat)\s*\(?\s*(script:\s*)?['\"]+", "", text)
    return list(_of_lines(text, start=1))
