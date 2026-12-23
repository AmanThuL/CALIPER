"""Keep the machine and the secrets of the analysed code out of reports.

A report names its repository, not where it is checked out, and carries no path of the
user, of Caliper's installation or of its scratch directories: reports are shared, and the
same change must give the same report on every machine.

Any metric may quote a line that holds a secret, and a report outlives the force-push that
removes the commit. Every output is made from the redacted report, so secrets are hidden
here, once for all metrics and formats.
"""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from caliper.core import credentials
from caliper.engines.base import engine_home
from caliper.engines.secrets import redact, redact_tokens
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
    """A text filter for paths below ``repo``, Caliper's scratch directories and secrets.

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
        return redact_tokens(text)

    return apply


def _walk(value: Any, clean: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, list):
        return [_walk(item, clean) for item in value]
    if isinstance(value, dict):
        return {clean(key): _walk(item, clean) for key, item in value.items()}
    return value


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        yield from _strings([*value, *value.values()])


def _quotation(text: str) -> str:
    return credentials.hide(redact(text))


def redact_report(report: Report, repo: Path) -> Report:
    everything, checkout = redactor(repo), redactor(repo, machine=False)

    def quoting(item: dict[str, Any]) -> dict[str, Any]:
        """A finding or trigger. It quotes source, so what surrounds a secret counts too."""
        evidence = item.pop("evidence", None)
        item = _walk(item, everything)
        item["message"] = _quotation(item["message"])
        if item.get("symbol"):
            item["symbol"] = _quotation(item["symbol"])
        if evidence is not None:
            # A snippet is source text of the repository. Elsewhere only paths that Caliper
            # itself could have put in are replaced.
            item["evidence"] = {
                key: _walk(
                    value, _quotation if key == "snippet" else lambda t: _quotation(checkout(t))
                )
                for key, value in evidence.items()
            }
        return item

    data = report.model_dump(mode="json")
    quotes = [holder.pop("findings") for holder in (data, *data["metrics"].values())]
    triggers = data.pop("triggers")
    # One line may name what another one, or a message about it, quotes without a name.
    known = {secret for text in _strings([quotes, triggers]) for secret in credentials.find(text)}
    data = _walk(data, everything)
    for holder, findings in zip((data, *data["metrics"].values()), quotes, strict=True):
        holder["findings"] = [quoting(f) for f in findings]
    data["triggers"] = [quoting(t) for t in triggers]
    config = data["config"]
    for key in ("policy_path", "contract_path"):
        # A file given from outside the repository is identified by its name.
        if config[key] and config[key].startswith(("/", "~", "<")):
            config[key] = PurePosixPath(config[key]).name
    return Report.model_validate(_walk(data, credentials.hider(known)) if known else data)
