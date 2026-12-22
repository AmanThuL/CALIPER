"""Keep the machine out of reports.

A report names its repository, not where it is checked out, and carries no path of the
user, of Caliper's installation or of its scratch directories: reports are shared, and the
same change must give the same report on every machine.
"""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from caliper.engines.base import engine_home
from caliper.errors import CaliperError
from caliper.ingest.gitio import GitRepo
from caliper.schema.v1_1 import Report

__all__ = ["redact_report", "redactor", "repository_name"]

_UNSAFE_NAME = re.compile(r"[^\w.+ -]")
# git's scp-like remote syntax: [user@]host:path
_SCP = re.compile(r"[^/]{2,}:(?!//)")


def _name_of_url(url: str) -> str:
    """Last path component of a remote URL, never its host, user or token."""
    url = url.strip()
    if "://" in url:
        try:
            path = urlsplit(url).path
        except ValueError:
            return ""
    else:
        match = _SCP.match(url)
        path = url[match.end() :] if match else url
    path = path.split("?")[0].split("#")[0].rstrip("/")
    path = path.removesuffix("/.git").removesuffix(".git").rstrip("/")
    name = path.rsplit("/", 1)[-1]
    return "" if "@" in name or name in (".", "..") else name


def repository_name(root: Path) -> str:
    """The name of the origin repository, else of the top directory of the checkout."""
    name = ""
    try:
        result = GitRepo(root).run("config", "--get", "remote.origin.url", check=False)
    except CaliperError:
        pass
    else:
        if result.returncode == 0:
            name = _name_of_url(result.stdout.decode("utf-8", "replace"))
    return _UNSAFE_NAME.sub("-", name or root.name)[:200] or "repository"


def _spellings(path: Path | str) -> list[str]:
    """A directory as given and with links resolved; nothing for a filesystem root."""
    found = {str(path), os.path.realpath(path)}
    return sorted((p for p in found if len(Path(p).parts) > 1), key=len, reverse=True)


def redactor(repo: Path, *, machine: bool = True) -> Callable[[str], str]:
    """A text filter for paths below ``repo`` and Caliper's scratch directories.

    With ``machine`` it also hides the engine directory and the home directory.
    """
    rules: list[tuple[re.Pattern[str], Callable[[re.Match[str]], str]]] = []

    def directory(path: Path | str, inside: str, alone: str) -> None:
        for spelling in _spellings(path):
            pattern = re.compile(rf"(?<![\w.~-]){re.escape(spelling)}(?![\w.-])(/)?")
            rules.append((pattern, lambda m: inside if m[1] else alone))

    directory(repo, "", ".")
    for temporary in _spellings(tempfile.gettempdir()):
        scratch = re.compile(rf"{re.escape(temporary)}/caliper-[^/\s'\":,;()\]]+")
        rules.append((scratch, lambda _m: "<scratch>"))
    if machine:
        directory(engine_home(), "<engines>/", "<engines>")
        directory(Path.home(), "~/", "~")

    def apply(text: str) -> str:
        for pattern, replacement in rules:
            text = pattern.sub(replacement, text)
        return text

    return apply


def _walk(value: Any, clean: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, list):
        return [_walk(item, clean) for item in value]
    if isinstance(value, dict):
        return {key: _walk(item, clean) for key, item in value.items()}
    return value


def redact_report(report: Report, repo: Path) -> Report:
    everything, checkout = redactor(repo), redactor(repo, machine=False)
    data = report.model_dump(mode="json")
    evidence = [finding.pop("evidence", {}) for finding in data["findings"]]
    data = _walk(data, everything)
    for finding, original in zip(data["findings"], evidence, strict=True):
        # A snippet is source text of the repository, quoted as it is. Elsewhere only
        # what Caliper itself could have put in is replaced.
        finding["evidence"] = {
            key: item if key == "snippet" else _walk(item, checkout)
            for key, item in original.items()
        }
    config = data["config"]
    for key in ("policy_path", "contract_path"):
        # A file given from outside the repository is identified by its name.
        if config[key] and config[key].startswith(("/", "~", "<")):
            config[key] = PurePosixPath(config[key]).name
    return Report.model_validate(data)
