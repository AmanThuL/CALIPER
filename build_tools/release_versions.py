"""Version spellings, the release stages and what a set of commits calls for.

wiki/Versioning-Standard.md sections 2 and 7. Used by release.py.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from packaging.version import InvalidVersion, Version

STAGES = ("alpha", "beta", "rc")
_PEP_STAGE = {"alpha": "a", "beta": "b", "rc": "rc"}
_SEMVER_STAGE = {pep: name for name, pep in _PEP_STAGE.items()}
PARTS = ("major", "minor", "patch", *STAGES, "final", "current")

_NUMBER = r"(0|[1-9]\d*)"
TAG = re.compile(rf"v{_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-(alpha|beta|rc)\.([1-9]\d*))?")
_CC_HEADER = re.compile(r"(?P<type>[A-Za-z]+)(?:\([^()\n]*\))?(?P<bang>!)?: \S")
_BREAKING_FOOTER = re.compile(r"^BREAKING[ -]CHANGE: ", re.MULTILINE)
_GATE_TRAILER = re.compile(r"^Gate-Behaviour: ", re.MULTILINE)
_LEVELS = {"patch": 1, "minor": 2, "major": 3}


class ReleaseError(Exception):
    """A release operation that must not proceed."""


def parse_version(text: str) -> Version:
    """A product version in canonical PEP 440 spelling: X.Y.Z, XaN, XbN or XrcN (N >= 1)."""
    try:
        version = Version(text)
    except InvalidVersion as exc:
        raise ReleaseError(f"{text!r} is not a PEP 440 version") from exc
    problems = (
        str(version) != text
        or len(version.release) != 3
        or version.epoch != 0
        or version.post is not None
        or version.dev is not None
        or version.local is not None
        or (version.pre is not None and version.pre[1] < 1)
    )
    if problems:
        raise ReleaseError(f"{text!r} is not one of X.Y.Z, X.Y.ZaN, X.Y.ZbN, X.Y.ZrcN")
    return version


def make_version(release: Sequence[int], stage: str | None = None, number: int = 1) -> Version:
    base = ".".join(str(part) for part in release)
    return Version(base if stage is None else f"{base}{_PEP_STAGE[stage]}{number}")


def stage_of(version: Version) -> str | None:
    return None if version.pre is None else _SEMVER_STAGE[version.pre[0]]


def semver_for(version: Version) -> str:
    base = ".".join(str(part) for part in version.release)
    if version.pre is None:
        return base
    return f"{base}-{stage_of(version)}.{version.pre[1]}"


def tag_for(version: Version) -> str:
    return f"v{semver_for(version)}"


def version_from_tag(tag: str) -> Version:
    match = TAG.fullmatch(tag)
    if match is None:
        raise ReleaseError(f"{tag!r} is not a release tag (vX.Y.Z or vX.Y.Z-alpha|beta|rc.N)")
    major, minor, patch, stage, number = match.groups()
    return make_version((int(major), int(minor), int(patch)), stage, int(number or 1))


def bump_release(release: Sequence[int], level: str) -> tuple[int, int, int]:
    major, minor, patch = release
    if level == "major":
        return major + 1, 0, 0
    if level == "minor":
        return major, minor + 1, 0
    return major, minor, patch + 1


def next_version(current: Version, part: str, *, pre: str | None, released: bool) -> Version:
    """The version ``bump <part>`` produces from ``current``."""
    if pre is not None and part not in _LEVELS:
        raise ReleaseError("--pre only applies to major, minor and patch")
    if part == "current":
        if released:
            raise ReleaseError(f"{current} is already released")
        return current
    stage = stage_of(current)
    if part in _LEVELS:
        if stage is not None and pre is None:
            raise ReleaseError(
                f"{current} is a pre-release: use alpha, beta, rc or final, "
                f"or retarget with `bump {part} --pre <stage>`"
            )
        return make_version(bump_release(current.release, part), pre)
    if stage is None:
        raise ReleaseError(
            f"{current} is a final version: open a pre-release with `bump <level> --pre {part}`"
            if part != "final"
            else f"{current} is already final"
        )
    if part == "final":
        return make_version(current.release)
    if STAGES.index(part) < STAGES.index(stage):
        raise ReleaseError(f"cannot move back from {stage} to {part}")
    if part != stage:
        return make_version(current.release, part)
    if not released:
        raise ReleaseError(f"{current} has not been released: use `bump current`")
    assert current.pre is not None
    return make_version(current.release, part, current.pre[1] + 1)


def classify_commits(messages: Iterable[str]) -> tuple[str | None, list[str]]:
    """Highest bump level implied by Conventional Commit messages, and the other headers."""
    level: str | None = None
    unconventional: list[str] = []
    for message in messages:
        header = message.strip().split("\n", 1)[0]
        if not header or header.startswith("Merge "):
            continue
        match = _CC_HEADER.match(header)
        if match is None:
            unconventional.append(header)
            continue
        kind = match["type"].lower()
        if match["bang"] or _BREAKING_FOOTER.search(message):
            found = "major"
        elif kind == "feat" or _GATE_TRAILER.search(message):
            found = "minor"
        elif kind in ("fix", "perf", "revert"):
            found = "patch"
        else:
            continue
        if level is None or _LEVELS[found] > _LEVELS[level]:
            level = found
    return level, unconventional


def suggest_version(
    current: Version, level: str | None, last_final: Version | None, *, released: bool
) -> Version | None:
    """The version the commits since the last tag call for, None when nothing releasable."""
    if not released:
        return current
    if level is None:
        return None
    stage = stage_of(current)
    if stage is None:
        return make_version(bump_release(current.release, level))
    assert current.pre is not None
    if last_final is not None:
        needed = bump_release(last_final.release, level)
        if needed > current.release[:3]:
            return make_version(needed, stage)
    return make_version(current.release, stage, current.pre[1] + 1)
