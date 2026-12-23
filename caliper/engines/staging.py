"""Shared input selection, staging and result handling for the code-hygiene engines.

External tools never see the analysed tree: they get private copies of exactly the
files in scope under neutral names, so no in-repo configuration, ignore file or
unusual path can influence them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from caliper.config.loader import load_languages
from caliper.engines.base import EngineResult, EngineStatus, ProcResult, run_process
from caliper.errors import IngestError
from caliper.ingest.shebang import interpreter_of

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = [
    "ECMA",
    "LintReport",
    "Smell",
    "crashed",
    "linter_failure",
    "source_files",
    "stage",
    "tool_version",
]

ECMA = ("typescript", "javascript")
_SUFFIXES = {".pyw": ".py"}
# Scripts without an extension; the tools go by the name of a file.
_SUFFIX_OF = {"python": ".py", "javascript": ".js", "typescript": ".ts"}


@dataclass(frozen=True, order=True)
class Smell:
    path: str
    line: int
    end_line: int
    rule: str
    message: str


@dataclass
class LintReport:
    smells: list[Smell] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)
    """Files the linter could not parse, so it may have missed smells in them."""


def source_files(ctx: AnalysisContext, abbr: str, *languages: str) -> list[str]:
    """Parsable files in scope for a metric, honouring its ``include_tests`` setting."""
    return [
        path
        for path in ctx.analysed_files(tests=ctx.policy.includes_tests(abbr))
        if ctx.language(path) in languages and ctx.head_module(path) is not None
    ]


def stage(
    read: Callable[[str], bytes | None],
    paths: Iterable[str],
    directory: Path,
    *,
    suffixes: Mapping[str, str] | None = None,
    replacements: Sequence[tuple[bytes, bytes]] = (),
) -> dict[str, str]:
    """Copy ``paths`` into ``directory`` under numbered names; returns name -> path.

    ``replacements`` neutralise in-source suppression markers and must keep the
    length of what they replace, so that positions stay valid.
    """
    directory.mkdir(parents=True, exist_ok=True)
    names: dict[str, str] = {}
    for index, path in enumerate(paths):
        data = read(path)
        if data is None:
            raise IngestError(f"cannot read {path!r}")
        for old, new in replacements:
            data = data.replace(old, new)
        suffix = Path(path).suffix.lower()
        suffix = _SUFFIXES.get(suffix, suffix)
        if not suffix and (interpreter := interpreter_of(data)):
            suffix = _SUFFIX_OF.get(load_languages().of_interpreter(interpreter) or "", "")
        name = f"f{index:06d}{(suffixes or {}).get(suffix, suffix)}"
        (directory / name).write_bytes(data)
        names[name] = path
    return names


@cache
def tool_version(executable: Path) -> str | None:
    """Last word of ``--version``."""
    proc = run_process([executable, "--version"], executable.parent, 30)
    words = proc.stdout_text.split()
    return words[-1] if proc.returncode == 0 and words else None


def crashed(engine: str, version: str | None, proc: ProcResult, detail: str) -> EngineResult[Any]:
    """The result for output that cannot be used although the process completed."""
    return EngineResult(engine, version, EngineStatus.CRASHED, detail[:500], proc.duration_ms)


def linter_failure(engine: str, version: str | None, proc: ProcResult) -> EngineResult[Any] | None:
    """The result of a linter that did not do its work; None when its output can be read.

    Exit code 0 means clean and 1 that there are findings.
    """
    if (status := proc.failure_status) is not None:
        detail = proc.stderr_text[:500]
        return EngineResult(engine, version, status, detail, proc.duration_ms)
    if proc.returncode not in (0, 1):
        return crashed(engine, version, proc, f"exit {proc.returncode}: {proc.stderr_text}")
    return None
