"""PR scope and description compliance (SDD 5.5, PRV). Advisory only."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from caliper.ingest.context import AnalysisContext
from caliper.ingest.prmeta import in_scope

_MAX_LISTED = 20
# Below this a test ratio says nothing about the change.
_MIN_PRODUCTION_LINES = 10
# Template headings, HTML comments, trailers and tool signatures are not a description.
_BOILERPLATE = re.compile(
    r"^[ \t]*+(#+ .*|[-*] \[[ xX]\].*|(Co-Authored-By|Signed-off-by|Caliper-Scope|[\w-]+-Session):.*|"
    r".*Generated with .*)$",
    re.MULTILINE,
)
# Titles that git and GitHub write themselves.
_GENERATED_TITLE = re.compile(
    r"(Revert|Reapply) \"|Merge (branch|pull request|remote-tracking branch|tag|commit) "
)
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)


@dataclass(frozen=True)
class Compliance:
    has_metadata: bool
    title_conventional: bool | None  # None without a title
    has_description: bool
    changed_files: int
    declared_scope: tuple[str, ...]
    out_of_scope: tuple[str, ...]
    production_lines: int
    test_lines: int

    @property
    def test_ratio(self) -> float | None:
        if self.production_lines < _MIN_PRODUCTION_LINES:
            return None
        return self.test_lines / self.production_lines


def described(body: str) -> bool:
    return bool(_BOILERPLATE.sub("", _COMMENT.sub("", body)).strip())


def _added_sloc(ctx: AnalysisContext, paths: Sequence[str]) -> int:
    total = 0
    for path in paths:
        module = ctx.head_module(path)
        if module is not None:
            total += len(module.code_lines & ctx.changed_lines(path))
    return total


def check(ctx: AnalysisContext) -> Compliance:
    pr = ctx.pr
    changed = sorted(ctx.changes)
    # Moving a file changes the place it leaves as much as the place it goes to.
    touched = sorted({p for c in ctx.changes.values() for p in (c.path, c.old_path) if p})
    source = [p for p in ctx.analysed_files() if ctx.changed_lines(p)]
    allowed = ctx.contract.scope.always_allowed if ctx.contract else ()
    outside = tuple(
        p for p in touched
        if pr.declared_paths and not in_scope(p, pr.declared_paths) and not in_scope(p, allowed)
    )  # fmt: skip
    title = pr.title.strip()
    pattern = ctx.policy.metrics.prv.title_pattern
    return Compliance(
        has_metadata=bool(title or pr.body.strip() or pr.declared_paths),
        title_conventional=(
            bool(re.match(pattern, title) or _GENERATED_TITLE.match(title)) if title else None
        ),
        has_description=described(pr.body),
        changed_files=len(changed),
        declared_scope=pr.declared_paths,
        out_of_scope=outside,
        production_lines=_added_sloc(ctx, [p for p in source if not ctx.is_test(p)]),
        test_lines=_added_sloc(ctx, [p for p in source if ctx.is_test(p)]),
    )


def listed(paths: Sequence[str]) -> list[str]:
    return list(paths[:_MAX_LISTED])
