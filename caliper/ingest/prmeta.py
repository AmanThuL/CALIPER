"""Pull-request metadata: title, body, author, agent and declared task scope.

Everything here is written by the author of the change, possibly an agent. It may be
reported and compared against the diff, but must never relax a rule.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from caliper.config.globs import match_glob
from caliper.config.loader import YAML_ERRORS
from caliper.errors import UsageError

MAX_INPUT_BYTES = 5_000_000
_TRAILER = re.compile(r"^[ \t>*-]*Caliper-Scope:[ \t]*(.+?)[ \t]*$", re.IGNORECASE | re.MULTILINE)
# Entries are separated by commas or blanks, except inside `{a,b}`.
_ENTRY = re.compile(r"(?:[^,\s{}]|\{[^{}]*\})+")


@dataclass(frozen=True)
class PRMetadata:
    title: str = ""
    body: str = ""
    declared_paths: tuple[str, ...] = ()
    """Files, directories or globs the task was meant to change."""
    author: str = ""
    agent: str = ""
    """Coding tool that produced the change, empty when unknown."""
    scope_source: str = ""
    """``cli``, ``plan``, ``trailer`` or empty when no scope is declared."""
    branch: str = ""


@dataclass(frozen=True)
class GitHubEvent:
    pr: PRMetadata
    base_sha: str | None
    head_sha: str | None


def _entries(text: str) -> list[str]:
    cleaned = (e.strip("`'\"").removeprefix("./") for e in _ENTRY.findall(text))
    return [e for e in cleaned if e]


def _unique(items: Sequence[str]) -> tuple[str, ...]:
    return tuple(sorted(set(items)))


def parse_scope_trailers(text: str) -> tuple[str, ...]:
    """Paths of every ``Caliper-Scope:`` line."""
    return _unique([e for line in _TRAILER.findall(text or "") for e in _entries(line)])


def _read_text(path: Path, kind: str) -> str:
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise UsageError(f"cannot read {kind} {path}: {exc}") from exc
    if len(data) > MAX_INPUT_BYTES:
        raise UsageError(f"{kind} {path} is larger than {MAX_INPUT_BYTES} bytes")
    return data.decode("utf-8", "replace")


def read_plan_file(path: Path) -> tuple[str, ...]:
    """Declared scope from a plan file.

    ``.yaml``/``.yml``/``.json``: a list, or a mapping with a ``scope``, ``paths`` or
    ``declared_paths`` list. Any other file: its ``Caliper-Scope:`` lines; a ``.txt`` or
    extensionless file without them is read as one entry per line (``#`` comments).
    """
    text = _read_text(path, "plan file")
    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml", ".json"):
        try:
            document: Any = yaml.safe_load(text)
        except YAML_ERRORS as exc:
            raise UsageError(f"plan file {path} is not valid: {exc}") from exc
        if isinstance(document, dict):
            document = next(
                (document[k] for k in ("scope", "paths", "declared_paths") if k in document), None
            )
        if not isinstance(document, list) or not all(isinstance(e, str) for e in document):
            raise UsageError(f"plan file {path} declares no list of scope paths")
        found = _unique([e.removeprefix("./") for e in document if e.strip()])
    else:
        found = parse_scope_trailers(text)
        if not found and suffix in (".txt", ""):
            lines = (line.strip() for line in text.splitlines())
            found = _unique(
                [e for line in lines if line and not line.startswith("#") for e in _entries(line)]
            )
    if not found:
        raise UsageError(f"plan file {path} declares no scope")
    return found


def in_scope(path: str, declared: Sequence[str]) -> bool:
    """Whether a file is covered by a declared entry (file, directory or glob)."""
    for entry in declared:
        trimmed = entry.rstrip("/")
        if trimmed in ("", ".", path) or path.startswith(trimmed + "/"):
            return True
        try:
            if match_glob(path, entry):
                return True
        except ValueError:
            continue
    return False


_AGENT_AUTHORS = {
    "claude": "claude-code",
    "claude[bot]": "claude-code",
    "copilot": "copilot",
    "copilot[bot]": "copilot",
    "copilot-swe-agent[bot]": "copilot",
    "cursor[bot]": "cursor",
    "cursoragent": "cursor",
    "devin-ai-integration[bot]": "devin",
    "chatgpt-codex-connector[bot]": "codex",
    "google-labs-jules[bot]": "jules",
}
_AGENT_BODY = (
    (re.compile(r"Generated with \[?Claude Code", re.IGNORECASE), "claude-code"),
    (re.compile(r"^Claude-Session:", re.IGNORECASE | re.MULTILINE), "claude-code"),
    (re.compile(r"chatgpt\.com/codex", re.IGNORECASE), "codex"),
    (re.compile(r"app\.devin\.ai/sessions", re.IGNORECASE), "devin"),
    (re.compile(r"cursor\.com/(agents|background-agent)", re.IGNORECASE), "cursor"),
    (re.compile(r"Generated with Gemini CLI", re.IGNORECASE), "gemini-cli"),
)
_AGENT_BRANCHES = {
    "claude/": "claude-code",
    "codex/": "codex",
    "copilot/": "copilot",
    "cursor/": "cursor",
    "devin/": "devin",
}


def detect_agent(author: str, body: str, branch: str) -> str:
    """Best-effort identification of the coding tool, from author, body and branch."""
    if agent := _AGENT_AUTHORS.get(author.lower()):
        return agent
    for pattern, agent in _AGENT_BODY:
        if pattern.search(body):
            return agent
    return next((a for prefix, a in _AGENT_BRANCHES.items() if branch.startswith(prefix)), "")


def _field(document: Any, *keys: str) -> str:
    for key in keys:
        document = document.get(key) if isinstance(document, dict) else None
    return document if isinstance(document, str) else ""


def read_github_event(path: Path) -> GitHubEvent:
    """Read a GitHub Actions event payload (``$GITHUB_EVENT_PATH``).

    Events without a ``pull_request`` object give empty metadata and no commits.
    """
    try:
        document = json.loads(_read_text(path, "event file"))
    except (ValueError, RecursionError) as exc:
        raise UsageError(f"event file {path} is not valid JSON: {exc}") from exc
    pull = document.get("pull_request") if isinstance(document, dict) else None
    if not isinstance(pull, dict):
        return GitHubEvent(PRMetadata(), None, None)
    title, body = _field(pull, "title"), _field(pull, "body")
    author, branch = _field(pull, "user", "login"), _field(pull, "head", "ref")
    metadata = build_metadata(title=title, body=body, author=author, branch=branch)
    return GitHubEvent(
        metadata, _field(pull, "base", "sha") or None, _field(pull, "head", "sha") or None
    )


def build_metadata(
    *,
    title: str | None = None,
    body: str | None = None,
    author: str | None = None,
    agent: str | None = None,
    branch: str | None = None,
    scope: Sequence[str] = (),
    plan_file: Path | None = None,
    event: GitHubEvent | None = None,
) -> PRMetadata:
    """Combine inputs. Explicit arguments win over the event payload.

    Declared scope comes from the first source present: ``scope`` (``--scope``), then
    ``plan_file``, then ``Caliper-Scope:`` trailers in the body.
    """
    base = event.pr if event else PRMetadata()
    title = base.title if title is None else title
    body = base.body if body is None else body
    author = base.author if author is None else author
    branch = base.branch if branch is None else branch
    declared, source = _unique([e for item in scope for e in _entries(item)]), "cli"
    if not declared and plan_file is not None:
        declared, source = read_plan_file(plan_file), "plan"
    if not declared:
        declared, source = parse_scope_trailers(body), "trailer"
    return PRMetadata(
        title=title,
        body=body,
        declared_paths=declared,
        author=author,
        agent=agent or detect_agent(author, body, branch),
        scope_source=source if declared else "",
        branch=branch,
    )
