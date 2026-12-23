"""14-day churn (SDD 5.2.4) and 90-day file hotspots, computed from git history.

Definition. With T the committer date of the analysed commit, H the rework horizon
(14 days) and W the window:

* cohort: non-blank source lines whose authoring commit has an author date in
  (T-H-W, T-H]. Each has been observable for the full horizon.
* reworked: cohort lines that a commit modified or deleted within H days of that
  author date.
* censored: lines authored after T-H. Their 14 days are not over, so counting them
  would bias the ratio downwards; they are reported separately and never scored.

Line identity. Commits are visited parents first and each is diffed against every
parent, so a line keeps its identity wherever a parent diff leaves it in place. Only
lines authored after T-H-W are represented, as (line number, line) pairs per file, so
older history never has to be read.

* merge: a line is new only if it is new against all parents (a conflict resolution);
  a parent's line that survives nowhere and was not removed by an earlier commit was
  removed by the merge.
* renames keep identity; lines whose tokens are unchanged are the same lines, so
  re-indenting, re-wrapping, quote style and trailing separators are not rework.
* a revert removes the reverted lines; what it restores are new lines.
* a block that a commit removes in one place and adds in another, in the same file or a
  different one, was moved: its lines keep their identity. It has to hold at least
  _MOVE_MIN_CHARS letters and digits, so that boilerplate does not pair up by chance, and
  each removed line is used once: a second copy is new code. Moves made while resolving a
  merge count as rework.

Commit dates come from the repository and are not trustworthy evidence; CHR is an
advisory metric and never gates.
"""

from __future__ import annotations

import math
import re
import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from itertools import islice

from caliper.errors import GitError
from caliper.ingest.gitio import REGULAR_MODES, GitRepo

__all__ = [
    "ChurnResult",
    "FileChurn",
    "HistoryTimeout",
    "Hotspot",
    "HotspotResult",
    "ShallowHistory",
    "compute_churn",
    "compute_hotspots",
]

_DAY = 86_400
_BATCH = 200
_TOP_FILES = 10
_ENV = {"GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"}
_TOKEN = re.compile(rb"\w+|[^\w\s]")
# Above this a token comparison is too slow; such a block counts as rewritten.
_MAX_BLOCK_TOKENS = 4000
# The threshold of `git diff --color-moved` for a block that is not a coincidence.
_MOVE_MIN_CHARS = 20
# A line repeated more often than this is only followed from its first occurrences.
_MAX_MOVE_CANDIDATES = 64
_HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SECTION = re.compile(rb"^diff --git ", re.MULTILINE)
_GENERATED = re.compile(
    rb"^\s*(?:#|//|/\*|\*)(?=.*(?:@generated\b|\bcode generated\b.*\bdo not edit\b"
    rb"|\bauto-?generated\b.*\bdo not (?:edit|modify)\b))",
    re.IGNORECASE,
)
_GENERATED_HEADER_LINES = 5


class ShallowHistory(Exception):
    """The clone lacks history, so lines cannot be traced to their authoring commit."""


class HistoryTimeout(Exception):
    """The history walk exceeded its deadline."""


@dataclass(frozen=True)
class FileChurn:
    path: str
    added: int
    reworked: int


@dataclass(frozen=True)
class ChurnResult:
    end_commit: str
    end_time: int
    """Committer date of the end commit, seconds since the epoch."""
    window_days: int
    horizon_days: int
    added: int
    """Cohort lines (fully observed)."""
    reworked: int
    censored_added: int
    censored_reworked: int
    """Censored lines already reworked; not part of the ratio."""
    commits: int
    """Commits that were diffed."""
    files: tuple[FileChurn, ...] = ()
    """Cohort files with the most reworked lines."""

    @property
    def censored_share(self) -> float:
        """Share of all lines authored since T-H-W that are not yet fully observed."""
        total = self.added + self.censored_added
        return self.censored_added / total if total else 0.0


@dataclass(frozen=True)
class Hotspot:
    path: str
    churn: int
    """Lines added plus deleted in the window."""
    rank: int


@dataclass(frozen=True)
class HotspotResult:
    window_days: int
    files_ranked: int
    hotspots: tuple[Hotspot, ...] = ()


@dataclass(frozen=True)
class _Commit:
    oid: str
    parents: tuple[str, ...]
    author_time: int
    commit_time: int


@dataclass(eq=False, slots=True)
class _Line:
    born: int
    path: str
    removed: int | None = None


# (line number, line), sorted by number. A re-wrapped line can occupy several numbers.
_Entries = list[tuple[int, _Line]]
_State = dict[str, _Entries]


@dataclass(frozen=True, slots=True)
class _Unpaired:
    """A non-blank line that a hunk removes or adds and that has no counterpart in it."""

    region: tuple[int, int]
    """File and run of neighbouring unpaired lines; a move does not cross runs."""
    number: int
    text: bytes
    lines: tuple[_Line, ...] = ()
    """Tracked lines on a removed line."""


@dataclass
class _Applied:
    """What a diff did to the tracked lines of one file."""

    entries: _Entries = field(default_factory=list)
    lost: list[_Line] = field(default_factory=list)
    """Tracked lines that did not survive."""
    removed: list[_Unpaired] = field(default_factory=list)
    added: list[_Unpaired] = field(default_factory=list)

    @property
    def new_numbers(self) -> set[int]:
        return {line.number for line in self.added}


@dataclass(frozen=True)
class _Hunk:
    old_start: int
    old: list[bytes]
    new_start: int
    new: list[bytes]


@dataclass(frozen=True)
class _FileDiff:
    old_path: str | None
    new_path: str | None
    hunks: list[_Hunk] = field(default_factory=list)


class _Git:
    """git calls that share one deadline."""

    def __init__(self, repo: GitRepo, deadline: float | None) -> None:
        self.repo = repo
        self.deadline = deadline

    def check(self) -> None:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise HistoryTimeout("history analysis exceeded its time limit")

    def output(self, *args: str, input_data: bytes | None = None) -> bytes:
        self.check()
        left = None if self.deadline is None else self.deadline - time.monotonic()
        try:
            return self.repo.output(
                *args, input_data=input_data, env=_ENV, timeout=max(1.0, left or 3600.0)
            )
        except GitError:
            self.check()
            raise

    def require_full_history(self) -> None:
        if self.output("rev-parse", "--is-shallow-repository").strip() != b"false":
            raise ShallowHistory(
                "shallow clone: history is truncated (fetch it, e.g. git fetch --unshallow)"
            )


def _pathspecs(extensions: Sequence[str]) -> list[str]:
    return [f":(icase,glob)**/*{ext}" for ext in sorted(extensions)]


# -- diff parsing ------------------------------------------------------------


def _hunks(section: bytes) -> list[_Hunk]:
    lines = section.split(b"\n")
    hunks: list[_Hunk] = []
    i = 0
    while i < len(lines):
        match = _HUNK.match(lines[i])
        i += 1
        if not match:
            continue
        old_start, old_count, new_start, new_count = (
            int(g) if g is not None else 1 for g in match.groups()
        )
        sides: list[list[bytes]] = []
        for count in (old_count, new_count):
            side: list[bytes] = []
            while len(side) < count:
                if i >= len(lines):
                    raise GitError("truncated git diff output")
                if not lines[i].startswith(b"\\"):
                    side.append(lines[i][1:])
                i += 1
            sides.append(side)
        hunks.append(_Hunk(old_start, sides[0], new_start, sides[1]))
    return hunks


def _parse_diff(chunk: bytes, include: Callable[[str], bool]) -> list[_FileDiff]:
    """One commit/parent section of ``diff-tree -z --raw -p``."""
    position = 1 if chunk.startswith(b"\n") else 0
    records: list[tuple[str, str, str, str, str]] = []
    while chunk[position : position + 1] == b":":
        end = chunk.index(b"\0", position)
        old_mode, new_mode, _, _, status = chunk[position + 1 : end].decode("ascii").split()
        position = end + 1
        paths: list[str] = []
        for _ in range(2 if status[0] in "RC" else 1):
            end = chunk.index(b"\0", position)
            paths.append(chunk[position:end].decode("utf-8", "surrogateescape"))
            position = end + 1
        records.append((old_mode, new_mode, status[0], paths[0], paths[-1]))
    sections = _SECTION.split(chunk[position:].lstrip(b"\0"))[1:]
    diffs: list[_FileDiff] = []
    index = 0
    for old_mode, new_mode, status, old_path, new_path in records:
        # A type change is printed as a deletion followed by a creation.
        used = 2 if status == "T" else 1
        own = sections[index : index + used]
        index += used
        old = old_path if old_mode in REGULAR_MODES and include(old_path) else None
        new = new_path if new_mode in REGULAR_MODES and include(new_path) else None
        if old is None and new is None:
            continue
        if len(own) != used:
            raise GitError("could not parse git diff output")
        if status == "T":
            # Only the side that is a regular file has meaningful lines.
            hunks = _hunks(own[0] if old is not None else own[1])
        elif old_mode not in REGULAR_MODES and status != "A":
            hunks = []
        else:
            hunks = _hunks(own[0])
        if old is not None and new is None and new_mode in REGULAR_MODES:
            # Renamed out of scope: the lines left the measured set, they were not reworked.
            diffs.append(_FileDiff(old, None, []))
            continue
        diffs.append(_FileDiff(old, new, hunks))
    if index != len(sections):
        raise GitError("could not parse git diff output")
    return diffs


def _diffs(
    git: _Git,
    requests: Sequence[tuple[str, str | None]],
    specs: Sequence[str],
    include: Callable[[str], bool],
) -> Iterator[list[_FileDiff]]:
    """Diffs of (commit, parent) pairs in request order, a batch of them per process."""
    for start in range(0, len(requests), _BATCH):
        batch = requests[start : start + _BATCH]
        stdin = "".join(f"{c} {p}\n" if p else f"{c}\n" for c, p in batch).encode("ascii")
        output = git.output(
            "diff-tree",
            "--stdin",
            "--root",
            "--always",
            "-r",
            "--raw",
            "-p",
            "-z",
            "-U0",
            "--inter-hunk-context=0",
            "-M",
            "-l10000",
            "--full-index",
            "--text",  # an in-tree `-diff` attribute must not hide changed lines
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--diff-algorithm=histogram",
            "--no-indent-heuristic",
            "--format=%x01%H",
            "--",
            *specs,
            input_data=stdin,
        )
        position = 0
        headers = [b"\x01" + c.encode("ascii") + b"\0" for c, _ in batch]
        for i, header in enumerate(headers):
            git.check()
            if not output.startswith(header, position):
                raise GitError("could not parse git diff output")
            begin = position + len(header)
            end = len(output) if i + 1 == len(headers) else output.find(headers[i + 1], begin)
            if end < 0:
                raise GitError("could not parse git diff output")
            position = end
            yield _parse_diff(output[begin:end], include)


# -- line matching -----------------------------------------------------------


def _is_word(token: bytes) -> bool:
    return token[:1].isalnum() or token[:1] == b"_"


def _tokens(lines: Sequence[bytes]) -> tuple[list[bytes], list[int]]:
    """The code of a block without its layout, and the line each token came from."""
    tokens: list[bytes] = []
    owners: list[int] = []
    for number, line in enumerate(lines):
        found = _TOKEN.findall(line.replace(b"'", b'"'))
        if found and found[-1] == b";":
            found.pop()
        tokens += found
        owners += [number] * len(found)
    # Formatters add or drop the comma before a closing bracket.
    keep = [
        i
        for i, token in enumerate(tokens)
        if not (token == b"," and i + 1 < len(tokens) and tokens[i + 1] in (b")", b"]", b"}"))
    ]
    return [tokens[i] for i in keep], [owners[i] for i in keep]


def _anchors(old: Sequence[bytes], new: Sequence[bytes]) -> list[tuple[int, int, int]]:
    """Runs of identical lines that say enough (two words) to be paired on sight."""

    def keys(lines: Sequence[bytes], side: str) -> list[object]:
        result: list[object] = []
        for number, line in enumerate(lines):
            tokens = _tokens([line])[0]
            words = sum(_is_word(t) for t in tokens)
            result.append(tuple(tokens) if words >= 2 else (side, number))
        return result

    matcher = SequenceMatcher(None, keys(old, "old"), keys(new, "new"), autojunk=False)
    return [(m.a, m.b, m.size) for m in matcher.get_matching_blocks()]


def _relaid(old: Sequence[bytes], new: Sequence[bytes]) -> list[tuple[int, int]]:
    """Link lines through their common tokens and keep the groups with no other token."""
    old_tokens, old_owners = _tokens(old)
    new_tokens, new_owners = _tokens(new)
    if not old_tokens or not new_tokens:
        return []
    if max(len(old_tokens), len(new_tokens)) > _MAX_BLOCK_TOKENS:
        return []
    matcher = SequenceMatcher(None, old_tokens, new_tokens, autojunk=False)
    links: set[tuple[int, int]] = set()
    changed_old: set[int] = set()
    changed_new: set[int] = set()
    old_end = new_end = 0
    for i, j, size in matcher.get_matching_blocks():
        changed_old.update(old_owners[old_end:i])
        changed_new.update(new_owners[new_end:j])
        links.update((old_owners[i + n], new_owners[j + n]) for n in range(size))
        old_end, new_end = i + size, j + size
    # Matching preserves order, so change spreads along links in one pass each way.
    ordered = sorted(links)
    for sweep in (ordered, ordered[::-1]):
        for i, j in sweep:
            if i in changed_old or j in changed_new:
                changed_old.add(i)
                changed_new.add(j)
    return [(j, i) for i, j in ordered if i not in changed_old]


def _match(old: Sequence[bytes], new: Sequence[bytes]) -> list[tuple[int, int]]:
    """(new index, old index) pairs of the lines a hunk only re-laid out.

    A group of lines is unchanged if it differs in nothing but whitespace, line breaks,
    quote style and trailing separators.
    """
    pairs: list[tuple[int, int]] = []
    old_end = new_end = 0
    for i, j, size in _anchors(old, new):
        pairs.extend((new_end + b, old_end + a) for b, a in _relaid(old[old_end:i], new[new_end:j]))
        pairs.extend((j + n, i + n) for n in range(size))
        old_end, new_end = i + size, j + size
    return pairs


def _runs(
    side: Sequence[bytes],
    paired: set[int],
    first: int,
    file: int,
    out: list[_Unpaired],
    inside: dict[int, list[_Line]] | None = None,
) -> None:
    """Append the unpaired non-blank lines of one side of a hunk to ``out``."""
    run = out[-1].region[1] + 1 if out else 0
    for i, text in enumerate(side):
        if i in paired:
            run += 1
        elif text.strip():
            held = tuple(inside.get(i, ())) if inside else ()
            out.append(_Unpaired((file, run), first + i, text, held))


def _apply(entries: _Entries, hunks: Sequence[_Hunk], file: int = 0) -> _Applied:
    """Move tracked lines across a diff. ``file`` tells the regions of files apart."""
    done = _Applied()
    result = done.entries
    cursor = offset = 0
    for hunk in hunks:
        # An empty side is numbered by the line before the insertion or deletion.
        old_from = hunk.old_start if hunk.old else hunk.old_start + 1
        new_from = hunk.new_start if hunk.new else hunk.new_start + 1
        while cursor < len(entries) and entries[cursor][0] < old_from:
            number, line = entries[cursor]
            result.append((number + offset, line))
            cursor += 1
        inside: dict[int, list[_Line]] = {}
        while cursor < len(entries) and entries[cursor][0] < old_from + len(hunk.old):
            number, line = entries[cursor]
            inside.setdefault(number - old_from, []).append(line)
            cursor += 1
        pairs = _match(hunk.old, hunk.new)
        _runs(hunk.old, {o for _, o in pairs}, old_from, file, done.removed, inside)
        _runs(hunk.new, {n for n, _ in pairs}, new_from, file, done.added)
        kept = {(new_from + n, line) for n, o in pairs for line in inside.get(o, ())}
        result.extend(sorted(kept, key=lambda entry: (entry[0], entry[1].born)))
        survivors = {line for _, line in kept}
        done.lost.extend(line for held in inside.values() for line in held if line not in survivors)
        offset += len(hunk.new) - len(hunk.old)
    result.extend((number + offset, line) for number, line in entries[cursor:])
    return done


def _moves(
    removed: Sequence[_Unpaired], added: Sequence[_Unpaired]
) -> list[tuple[_Unpaired, _Unpaired]]:
    """(removed, added) pairs of the blocks a commit only moved."""
    if not removed or not added:
        return []
    old = [tuple(_tokens([line.text])[0]) for line in removed]
    new = [tuple(_tokens([line.text])[0]) for line in added]
    weights = [sum(len(t) for t in key if _is_word(t)) for key in new]
    places: dict[tuple[bytes, ...], deque[int]] = {}
    for i, key in enumerate(old):
        places.setdefault(key, deque()).append(i)
    free = [True] * len(old)

    def matches(i: int, j: int, before_i: int, before_j: int) -> bool:
        """Whether both lines agree and continue the block the other two belong to."""
        return (
            0 <= i < len(old)
            and 0 <= j < len(new)
            and free[i]
            and old[i] == new[j]
            and removed[i].region == removed[before_i].region
            and added[j].region == added[before_j].region
        )

    pairs = []
    start = 0  # first added line that is not part of a move yet
    j = 0
    while j < len(new):
        best = (0, 0)
        # A block is entered at a line with a word: closing brackets are everywhere.
        candidates = places.get(new[j], deque()) if weights[j] else deque()
        while candidates and not free[candidates[0]]:
            candidates.popleft()
        for i in islice(candidates, _MAX_MOVE_CANDIDATES):
            size = int(free[i])
            while size and matches(i + size, j + size, i, j):
                size += 1
            best = max(best, (size, -i))
        size, i = best[0], -best[1]
        if sum(weights[j : j + size]) < _MOVE_MIN_CHARS:
            j += 1
            continue
        end = j + size
        while j > start and matches(i - 1, j - 1, i, j):
            i, j, size = i - 1, j - 1, size + 1
        for n in range(size):
            free[i + n] = False
            pairs.append((removed[i + n], added[j + n]))
        start = j = end
    return pairs


def _has_marker(lines: Sequence[bytes]) -> bool:
    return any(_GENERATED.match(line) for line in lines[:_GENERATED_HEADER_LINES])


@dataclass
class _Side:
    """A merge seen from one parent."""

    view: _State
    """The parent's tracked lines, at their place in the merge."""
    added: dict[str, set[int]] = field(default_factory=dict)
    """Numbers of the lines this parent does not have, per changed file."""
    left: set[_Line] = field(default_factory=set)
    """Lines of files that left the measured set, which is not a removal."""
    touched: set[str] = field(default_factory=set)


class _Walk:
    def __init__(self, start: int) -> None:
        self.start = start
        self.lines: list[_Line] = []
        self.generated: set[str] = set()

    def _birth(self, commit: _Commit, path: str, numbers: set[int]) -> _Entries:
        if commit.author_time <= self.start:
            return []
        born = [(n, _Line(commit.author_time, path)) for n in sorted(numbers)]
        self.lines.extend(line for _, line in born)
        return born

    def _note_generated(self, diff: _FileDiff) -> None:
        if diff.new_path is not None and diff.hunks:
            head = diff.hunks[0]
            if head.new_start == 1 and _has_marker(head.new):
                self.generated.add(diff.new_path)

    def commit(self, commit: _Commit, state: _State, diffs: list[_FileDiff]) -> _State:
        """Apply a root or single-parent commit to ``state`` (consumed)."""
        inputs = [state.pop(d.old_path, []) if d.old_path else [] for d in diffs]
        applied: list[_Applied] = []
        for index, (diff, entries) in enumerate(zip(diffs, inputs, strict=True)):
            self._note_generated(diff)
            if diff.new_path is None and not diff.hunks:
                applied.append(_Applied())  # the lines left the measured set
                continue
            if diff.new_path is not None:
                for _, line in entries:
                    line.path = diff.new_path
            applied.append(_apply(entries, diff.hunks, index))

        moved: set[_Line] = set()
        arrived: dict[int, set[int]] = {}
        for source, target in _moves(
            [line for a in applied for line in a.removed],
            [line for a in applied for line in a.added],
        ):
            index = target.region[0]
            path = diffs[index].new_path
            assert path is not None  # only a file that exists has added lines
            arrived.setdefault(index, set()).add(target.number)
            for line in source.lines:
                line.path = path
                applied[index].entries.append((target.number, line))
                moved.add(line)

        for index, (diff, done) in enumerate(zip(diffs, applied, strict=True)):
            self._remove([line for line in done.lost if line not in moved], commit.author_time)
            if diff.new_path is None:
                continue
            new = done.new_numbers - arrived.get(index, set())
            born = self._birth(commit, diff.new_path, new)
            if merged := sorted(done.entries + born, key=lambda entry: entry[0]):
                state[diff.new_path] = merged
        return state

    def merge(self, commit: _Commit, parents: list[_State], diffs: list[list[_FileDiff]]) -> _State:
        sides = [self._side(state, d) for state, d in zip(parents, diffs, strict=True)]
        touched = set().union(*(side.touched for side in sides))
        # Files that no parent changed since the fork share one list and need no work.
        for path in set().union(*parents):
            held = [state.get(path) for state in parents]
            if any(entries is not held[0] for entries in held):
                touched.add(path)

        result: _State = dict(sides[0].view)
        survivors: set[_Line] = set().union(*(side.left for side in sides))
        for path in sorted(touched):
            owned = [entry for side in sides for entry in side.view.get(path, [])]
            survivors.update(line for _, line in owned)
            # Two lines on one number are the same text added on both sides (a
            # cherry-pick, say); both stay, so that a later rework counts for both.
            entries: _Entries = list(dict.fromkeys(owned))
            if all(path in side.added for side in sides):
                new = set.intersection(*(side.added[path] for side in sides))
                entries.extend(self._birth(commit, path, new - {n for n, _ in entries}))
            if entries:
                result[path] = sorted(entries, key=lambda entry: entry[0])
            else:
                result.pop(path, None)

        before = (line for state in parents for path in touched for _, line in state.get(path, []))
        for line in before:
            if line.removed is None and line not in survivors:
                line.removed = commit.author_time
        return result

    def _side(self, state: _State, diffs: list[_FileDiff]) -> _Side:
        """Carry the lines of one parent over to the merge."""
        side = _Side(dict(state))
        inputs = [side.view.pop(d.old_path, []) if d.old_path else [] for d in diffs]
        for diff, entries in zip(diffs, inputs, strict=True):
            self._note_generated(diff)
            side.touched.update(p for p in (diff.old_path, diff.new_path) if p)
            if diff.new_path is None:
                if not diff.hunks:
                    side.left.update(line for _, line in entries)
                continue
            for _, line in entries:
                line.path = diff.new_path
            done = _apply(entries, diff.hunks)
            side.view[diff.new_path], side.added[diff.new_path] = done.entries, done.new_numbers
        return side

    @staticmethod
    def _remove(lines: Sequence[_Line], when: int) -> None:
        for line in lines:
            line.removed = when if line.removed is None else min(line.removed, when)


def _commits(git: _Git, head: str) -> list[_Commit]:
    """Every commit reachable from ``head``, parents first."""
    output = git.output(
        "log",
        "--topo-order",
        "--reverse",
        "--no-show-signature",
        "--format=%H%x09%P%x09%at%x09%ct",
        "--end-of-options",
        head,
    )
    commits = []
    for record in output.decode("ascii", "replace").splitlines():
        oid, parents, author, committer = record.split("\t")
        commits.append(_Commit(oid, tuple(parents.split()), int(author or 0), int(committer or 0)))
    return commits


def _generated_at_head(git: _Git, head: str, paths: set[str]) -> set[str]:
    """Files that carry a generated-code header which predates the walked commits."""
    found = set()
    for entry in git.repo.tree_entries(head):
        if entry.path in paths and entry.is_regular:
            git.check()
            data = git.repo.read_blob(entry.oid) or b""
            if _has_marker(data[:4096].split(b"\n")):
                found.add(entry.path)
    return found


def compute_churn(
    repo: GitRepo,
    head: str,
    *,
    window_days: int,
    horizon_days: int,
    include: Callable[[str], bool],
    extensions: Sequence[str],
    deadline: float | None = None,
) -> ChurnResult:
    """Churn of the history leading to ``head``.

    ``include`` selects the measured paths among files with one of ``extensions``.
    Raises ShallowHistory, HistoryTimeout or GitError.
    """
    git = _Git(repo, deadline)
    git.require_full_history()
    head = repo.resolve_commit(head)
    commits = _commits(git, head)
    by_id = {c.oid: c for c in commits}
    end = by_id[head].commit_time
    horizon = horizon_days * _DAY
    start = end - horizon - window_days * _DAY

    # Only commits that author tracked lines, and their descendants, can matter.
    selected: dict[str, _Commit] = {}
    children: dict[str, int] = {}
    for commit in commits:
        if commit.author_time > start or any(p in selected for p in commit.parents):
            selected[commit.oid] = commit
            for parent in commit.parents:
                children[parent] = children.get(parent, 0) + 1

    requests = [(c.oid, p) for c in selected.values() for p in (c.parents or (None,))]
    stream = _diffs(git, requests, _pathspecs(extensions), include) if extensions else iter(())
    walk = _Walk(start)
    states: dict[str, _State] = {}
    for commit in selected.values():
        diffs = [next(stream, []) for _ in (commit.parents or (None,))]
        parents: list[_State] = []
        for parent in commit.parents:
            children[parent] -= 1
            state = states.get(parent, {})
            if children[parent] == 0:
                states.pop(parent, None)
            elif len(commit.parents) == 1:
                state = dict(state)
            parents.append(state)
        if len(parents) > 1:
            states[commit.oid] = walk.merge(commit, parents, diffs)
        else:
            states[commit.oid] = walk.commit(commit, parents[0] if parents else {}, diffs[0])

    ignored = walk.generated | _generated_at_head(git, head, {line.path for line in walk.lines})
    totals: dict[str, list[int]] = {}
    censored = censored_reworked = 0
    for line in walk.lines:
        if line.path in ignored:
            continue
        reworked = line.removed is not None and line.removed - line.born <= horizon
        if line.born > end - horizon:
            censored += 1
            censored_reworked += reworked
        else:
            total = totals.setdefault(line.path, [0, 0])
            total[0] += 1
            total[1] += reworked
    worst = sorted(totals.items(), key=lambda item: (-item[1][1], item[0]))[:_TOP_FILES]
    return ChurnResult(
        end_commit=head,
        end_time=end,
        window_days=window_days,
        horizon_days=horizon_days,
        added=sum(t[0] for t in totals.values()),
        reworked=sum(t[1] for t in totals.values()),
        censored_added=censored,
        censored_reworked=censored_reworked,
        commits=len(selected),
        files=tuple(FileChurn(path, a, r) for path, (a, r) in worst if r),
    )


def compute_hotspots(
    repo: GitRepo,
    ref: str,
    *,
    window_days: int,
    top_percent: float,
    files: Sequence[str],
    extensions: Sequence[str],
    deadline: float | None = None,
) -> HotspotResult:
    """The most churned of ``files`` in the ``window_days`` before commit ``ref``.

    At most ``ceil(top_percent% of files)`` are returned, and only files churned
    strictly more than the next one, so a tie at the cut selects none of the tied.
    """
    git = _Git(repo, deadline)
    git.require_full_history()
    ref = repo.resolve_commit(ref)
    end = int(git.output("show", "-s", "--format=%ct", "--end-of-options", ref).split()[-1])
    if not files or not extensions:
        return HotspotResult(window_days, len(files))
    output = git.output(
        "log",
        "--no-merges",
        "--topo-order",
        "--no-show-signature",
        "--numstat",
        "-z",
        "-M",
        "--no-ext-diff",
        "--no-textconv",
        "--format=",
        f"--max-age={end - window_days * _DAY}",
        "--end-of-options",
        ref,
        "--",
        *_pathspecs(extensions),
    )
    churn = dict.fromkeys(files, 0)
    current: dict[str, str] = {}  # older name -> name at ref
    fields = iter(output.split(b"\0"))
    for record in fields:
        parts = record.lstrip(b"\n").split(b"\t", 2)
        if len(parts) != 3:
            continue
        added, deleted, name = parts
        if name:
            path = name.decode("utf-8", "surrogateescape")
            path = current.get(path, path)
        else:
            old = next(fields).decode("utf-8", "surrogateescape")
            new = next(fields).decode("utf-8", "surrogateescape")
            path = current[old] = current.get(new, new)
        if path in churn and added != b"-":
            churn[path] += int(added) + int(deleted)
    ranked = sorted(churn.items(), key=lambda item: (-item[1], item[0]))
    limit = math.ceil(len(ranked) * top_percent / 100.0)
    cut = ranked[limit][1] if limit < len(ranked) else 0
    return HotspotResult(
        window_days,
        len(ranked),
        tuple(Hotspot(p, c, i) for i, (p, c) in enumerate(ranked[:limit], 1) if c > cut),
    )
