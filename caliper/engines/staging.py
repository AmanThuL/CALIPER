"""Shared input selection and staging for the code-hygiene engines.

External tools never see the analysed tree: they get private copies of exactly the
files in scope under neutral names, so no in-repo configuration, ignore file or
unusual path can influence them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from caliper.errors import IngestError

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["ECMA", "LintReport", "Smell", "source_files", "stage"]

ECMA = ("typescript", "javascript")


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
        name = f"f{index:06d}{(suffixes or {}).get(suffix, suffix)}"
        (directory / name).write_bytes(data)
        names[name] = path
    return names
