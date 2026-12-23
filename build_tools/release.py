"""Release tooling for the versioning standard in wiki/Versioning-Standard.md.

Version rules are in release_versions.py, the compared contracts in release_contracts.py and
their classification in release_classify.py. Reads and edits files in the repository. It never
commits, tags, pushes or publishes; ``bump`` prints the commands for a person to run.

    uv run python build_tools/release.py current|next|bump|check|notes|snapshot
"""

from __future__ import annotations

import argparse
import difflib
import itertools
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version
from release_classify import (
    Changes,
    classify,
    format_breaks,
    newly_enforced,
    schema_breaks,
)
from release_contracts import Contracts, load_contracts
from release_versions import (
    PARTS,
    STAGES,
    TAG,
    ReleaseError,
    classify_commits,
    make_version,
    next_version,
    parse_version,
    semver_for,
    stage_of,
    suggest_version,
    tag_for,
    version_from_tag,
)

VERSION_FILE = "caliper/_version.py"
CHANGELOG = "CHANGELOG.md"
SCHEMA_CHANGELOG = "docs/SCHEMA_CHANGELOG.md"
README = "README.md"
CONTRACTS_SNAPSHOT = "build_tools/snapshots/contracts.json"
SCHEMA_SNAPSHOT = "build_tools/snapshots/report-schema.json"
CALIBRATION_DIR = "docs/calibration"

_VERSION_LINE = re.compile(r'^__version__ = "([^"\n]*)"$', re.MULTILINE)
_README_LINE = re.compile(r"^(Current version: `)([^`\n]*)(`)", re.MULTILINE)
_SECTION = re.compile(r"^## \[([^\]]+)\](?: - (\d{4}-\d{2}-\d{2}))?( \[YANKED\])?[ \t]*$")
_LINK = re.compile(r"^\[([^\]]+)\]: (\S+)[ \t]*$")
_BULLET = re.compile(r"^\s*[-*] \S", re.MULTILINE)


# -- git ---------------------------------------------------------------------


@dataclass(frozen=True)
class Git:
    root: Path

    def _run(self, *args: str) -> str | None:
        try:
            result = subprocess.run(
                ["git", "-C", str(self.root), *args],
                capture_output=True,
                check=False,
                timeout=60,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ReleaseError(f"git {args[0]} failed: {exc}") from exc
        if result.returncode != 0:
            return None
        return result.stdout.decode("utf-8", "replace")

    def available(self) -> bool:
        return self._run("rev-parse", "--verify", "-q", "HEAD") is not None

    def is_shallow(self) -> bool:
        return (self._run("rev-parse", "--is-shallow-repository") or "").strip() == "true"

    def tags(self, *, reachable: bool = True) -> dict[Version, str]:
        """Release tags, only those reachable from HEAD unless ``reachable`` is False."""
        args = ["tag", "--list", "v*", *(["--merged", "HEAD"] if reachable else [])]
        found: dict[Version, str] = {}
        for tag in (self._run(*args) or "").split():
            if TAG.fullmatch(tag):
                found[version_from_tag(tag)] = tag
        return found

    def commit_of(self, ref: str) -> str | None:
        output = self._run("rev-parse", "--verify", "-q", f"{ref}^{{commit}}")
        return output.strip() if output else None

    def show(self, ref: str, path: str) -> str | None:
        return self._run("show", f"{ref}:{path}")

    def messages_since(self, ref: str | None) -> list[str]:
        spec = f"{ref}..HEAD" if ref else "HEAD"
        output = self._run("log", "--format=%B%x00", spec) or ""
        return [m for m in output.split("\x00") if m.strip()]


# -- changelog ---------------------------------------------------------------


@dataclass(frozen=True)
class Section:
    name: str
    date: str | None
    yanked: bool
    body: str

    @property
    def has_entries(self) -> bool:
        return _BULLET.search(self.body) is not None


def parse_changelog(text: str) -> list[Section]:
    sections: list[tuple[re.Match[str], list[str]]] = []
    for line in text.splitlines():
        heading = _SECTION.match(line)
        if heading:
            sections.append((heading, []))
        elif sections and not _LINK.match(line):
            sections[-1][1].append(line)
    return [
        Section(m[1], m[2], m[3] is not None, "\n".join(lines).strip("\n")) for m, lines in sections
    ]


def _number(section: Section) -> Version | None:
    try:
        return version_from_tag(f"v{section.name}")
    except ReleaseError:
        return None  # Unreleased, or a heading that `check` reports


def find_section(sections: Iterable[Section], name: str) -> Section | None:
    return next((s for s in sections if s.name == name), None)


def prereleases_of(sections: Iterable[Section], version: Version) -> list[Section]:
    """Sections of the pre-releases that led to a final version, newest first."""
    if version.pre is not None:
        return []
    return [s for s in sections if s.name.startswith(f"{semver_for(version)}-")]


def _repository_url(text: str) -> str:
    for line in text.splitlines():
        link = _LINK.match(line)
        if link and link[1] == "Unreleased":
            url = re.match(r"(https://\S+?)/(?:compare|commits|releases)/", link[2])
            if url:
                return url[1]
    raise ReleaseError(f"{CHANGELOG} needs an [Unreleased]: <repository>/commits/main link")


def release_changelog(text: str, version: Version, day: date) -> str:
    """Move the Unreleased entries into a dated section and rewrite the compare links."""
    name = semver_for(version)
    sections = parse_changelog(text)
    unreleased = find_section(sections, "Unreleased")
    if unreleased is None:
        raise ReleaseError(f"{CHANGELOG} has no [Unreleased] section")
    if find_section(sections, name):
        raise ReleaseError(f"{CHANGELOG} already has a section for {name}")
    note = ""
    if not unreleased.has_entries:
        stages = prereleases_of(sections, version)
        if not stages:
            raise ReleaseError(f"{CHANGELOG}: the Unreleased section has no entries")
        note = f"- Promoted from {stages[0].name} without changes."
    url = _repository_url(text)
    lines = [line for line in text.splitlines() if not _LINK.match(line)]
    start = next(
        i for i, line in enumerate(lines) if (m := _SECTION.match(line)) and m[1] == "Unreleased"
    )
    heading = ["", f"## [{name}] - {day.isoformat()}"]
    if note:
        heading += ["", note]
    lines[start + 1 : start + 1] = heading
    body = "\n".join(lines).rstrip("\n")
    names = [s.name for s in parse_changelog(body) if s.name != "Unreleased"]
    links = [f"[Unreleased]: {url}/compare/v{names[0]}...HEAD"]
    for newer, older in itertools.pairwise(names):
        links.append(f"[{newer}]: {url}/compare/v{older}...v{newer}")
    links.append(f"[{names[-1]}]: {url}/releases/tag/v{names[-1]}")
    return f"{body}\n\n" + "\n".join(links) + "\n"


# -- releases ----------------------------------------------------------------


def contracts_at(git: Git, ref: str) -> Contracts | None:
    data = git.show(ref, CONTRACTS_SNAPSHOT)
    schema = git.show(ref, SCHEMA_SNAPSHOT)
    if data is None or schema is None:
        return None
    return Contracts(json.loads(data), json.loads(schema))


def last_tag(tags: dict[Version, str], *, final: bool = False) -> str | None:
    """The newest release tag, of any stage or of a final release only."""
    numbers = [n for n in tags if n.pre is None or not final]
    return tags[max(numbers)] if numbers else None


def stage_problems(
    root: Path,
    version: Version,
    contracts: Contracts,
    previous: Contracts | None,
    tags: dict[Version, str],
) -> list[str]:
    """An rc or final that newly enforces a BLOCK rule needs calibration, a final also an rc."""
    newly = newly_enforced(previous, contracts)
    stage = stage_of(version)
    if stage not in (None, "rc") or not newly:
        return []
    problems: list[str] = []
    base = make_version(version.release)
    report = f"{CALIBRATION_DIR}/{base}.md"
    if not (root / report).is_file():
        problems.append(
            f"{version} enforces BLOCK rules without a calibration report: {', '.join(newly)}. "
            f"Commit {report} (wiki/Versioning-Standard.md, stage gates) or ship them with "
            "`enforced: false`."
        )
    if stage is None and not any(n.release == base.release and stage_of(n) == "rc" for n in tags):
        problems.append(
            f"{version} newly enforces {', '.join(newly)} and had no release candidate: "
            "release an rc first"
        )
    return problems


def compare_with(released: Contracts, contracts: Contracts, since: Version, root: Path) -> Changes:
    """Changes since the final release ``since``, with what the changelog declares about them."""
    entries = [
        section.body
        for section in parse_changelog(_read(root, CHANGELOG))
        if section.name == "Unreleased" or ((n := _number(section)) and n > since)
    ]
    return classify(released, contracts, "\n".join(entries))


def _undecided_message(changes: Changes) -> str | None:
    if not changes.undecided:
        return None
    lines = "".join(f"\n  - [LEVEL] {text}: WHY" for text in changes.undecided)
    return (
        "classify this: changed defaults without a fixed level. Add an entry under "
        f"`### Gate behaviour` in {CHANGELOG} for each, with [major] as LEVEL if it can fail a "
        f"merge that used to pass or removes protection, else [minor] or [patch]:{lines}"
    )


def level_problem(changes: Changes, released: Version, version: Version) -> str | None:
    """Why ``version`` is too small a step from the final release ``released``."""
    if version.major > released.major:
        return None
    if changes.major:
        return f"changes since {released} require a MAJOR release: {'; '.join(changes.major)}"
    if version.minor == released.minor and changes.minor:
        return (
            f"changes since {released} require at least a MINOR release: {'; '.join(changes.minor)}"
        )
    return None


def _dump(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _read(root: Path, name: str) -> str:
    try:
        return (root / name).read_text(encoding="utf-8")
    except OSError as exc:
        raise ReleaseError(f"cannot read {name}: {exc}") from exc


def read_version(root: Path) -> Version:
    matches = _VERSION_LINE.findall(_read(root, VERSION_FILE))
    if len(matches) != 1:
        raise ReleaseError(f'{VERSION_FILE} must hold exactly one `__version__ = "..."` line')
    return parse_version(matches[0])


def is_released(root: Path, git: Git, version: Version) -> bool:
    """Released means it has a dated changelog section or a tag."""
    section = find_section(parse_changelog(_read(root, CHANGELOG)), semver_for(version))
    return section is not None or (git.available() and version in git.tags(reachable=False))


# -- check -------------------------------------------------------------------


@dataclass
class CheckResult:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _check_single_source(root: Path, version: Version, result: CheckResult) -> None:
    project = tomllib.loads(_read(root, "pyproject.toml"))
    hatch = project.get("tool", {}).get("hatch", {}).get("version", {})
    if "version" in project.get("project", {}) or hatch.get("path") != VERSION_FILE:
        result.errors.append(f"pyproject.toml must take the version from {VERSION_FILE} only")
    for path in sorted((root / "caliper").rglob("*.py")):
        relative = path.relative_to(root).as_posix()
        if relative != VERSION_FILE and re.search(
            r"^__version__\s*=", path.read_text(encoding="utf-8", errors="replace"), re.MULTILINE
        ):
            result.errors.append(f"{relative} defines a second __version__")
    stated = _README_LINE.findall(_read(root, README))
    if [s[1] for s in stated] != [str(version)]:
        result.errors.append(f"{README} must state `Current version: `{version}`` exactly once")


def uncopied_hotfixes(
    sections: Iterable[Section], tags: dict[Version, str], elsewhere: dict[Version, str]
) -> list[str]:
    """Tags of fixes to a release in this history whose changelog section is not here."""
    present = {s.name for s in sections}
    return [
        name
        for number, name in sorted(elsewhere.items())
        if make_version((number.major, number.minor, 0)) in tags
        and semver_for(number) not in present
    ]


def _check_changelog(
    root: Path,
    tags: dict[Version, str],
    elsewhere: dict[Version, str],
    version: Version,
    tag: str | None,
    result: CheckResult,
) -> None:
    text = _read(root, CHANGELOG)
    sections = parse_changelog(text)
    result.errors.extend(
        f"{CHANGELOG}: cannot read the heading {line!r}; write `## [X.Y.Z] - YYYY-MM-DD`, "
        "then ` [YANKED]` if it applies (the reason goes below)"
        for line in text.splitlines()
        if line.startswith("## [") and not _SECTION.match(line)
    )
    unreleased = find_section(sections, "Unreleased")
    if unreleased is None or sections[0] is not unreleased:
        result.errors.append(f"{CHANGELOG} must start with an [Unreleased] section")
    released: list[Version] = []
    for section in sections:
        if section.name == "Unreleased":
            continue
        number = _number(section)
        if number is None:
            result.errors.append(f"{CHANGELOG}: [{section.name}] is not a SemVer release name")
            continue
        released.append(number)
        if section.date is None:
            result.errors.append(f"{CHANGELOG}: [{section.name}] has no date")
    if released != sorted(set(released), reverse=True):
        result.errors.append(f"{CHANGELOG}: versions must be unique and newest first")
    # A hotfix tagged on release/X.Y is recorded here too, without making this version older.
    if (own := [n for n in released if n not in elsewhere]) and version < max(own):
        result.errors.append(f"{version} is older than {max(own)} in {CHANGELOG}")
    for name in uncopied_hotfixes(sections, tags, elsewhere):
        result.warnings.append(f"{CHANGELOG}: copy the section of {name} from its release branch")
    for number, name in sorted(tags.items()):
        if number not in released:
            result.errors.append(f"{CHANGELOG} has no section for released tag {name}")
    current = find_section(sections, semver_for(version))
    if current is not None and not current.has_entries:
        result.errors.append(f"{CHANGELOG}: [{current.name}] is empty")
    if current is None and tag is not None:
        result.errors.append(f"{CHANGELOG} has no section for {semver_for(version)}")
    elif current is None and (unreleased is None or not unreleased.has_entries):
        result.errors.append(f"{CHANGELOG} describes neither {version} nor unreleased changes")


def _check_snapshots(root: Path, contracts: Contracts, result: CheckResult) -> Contracts | None:
    """Return the committed snapshot, and report where it differs from the code."""
    try:
        data = json.loads(_read(root, CONTRACTS_SNAPSHOT))
        schema = json.loads(_read(root, SCHEMA_SNAPSHOT))
    except (ReleaseError, ValueError) as exc:
        result.errors.append(f"contract snapshot unreadable ({exc}): run `release.py snapshot`")
        return None
    retired = data.get("retired_rules", {})
    for rule_id, rule in data["rules"].items():
        now = contracts.data["rules"].get(rule_id)
        if now is None:
            result.errors.append(f"rule {rule_id} disappeared: retire it with `snapshot --retire`")
        elif now["code"] != rule["code"]:
            result.errors.append(f"rule {rule_id} was renamed {rule['code']} -> {now['code']}")
    for rule_id in sorted(set(retired) & set(contracts.data["rules"])):
        result.errors.append(f"retired rule id {rule_id} was reused")
    if schema != contracts.schema:
        if data["schema_version"] == contracts.data["schema_version"]:
            hint = "if this version was already released, bump SCHEMA_VERSION; "
        else:
            hint = ""
        result.errors.append(f"report schema changed: {hint}then run `release.py snapshot`")
    if {**data, "retired_rules": {}} != contracts.data:
        result.errors.append("contracts differ from the snapshot: run `release.py snapshot`")
    version = contracts.data["schema_version"]
    heading = rf"^## {re.escape(version)}\b"
    if not re.search(heading, _read(root, SCHEMA_CHANGELOG), re.MULTILINE):
        result.errors.append(f"{SCHEMA_CHANGELOG} has no `## {version}` entry")
    return Contracts(data, schema)


def _major_minor(text: str) -> tuple[int, int]:
    major, minor = text.split(".")
    return int(major), int(minor)


def _check_against_last(
    git: Git, name: str, contracts: Contracts, recorded: Contracts, result: CheckResult
) -> None:
    """Schema and rule identity, compared with the newest release of any stage."""
    last = contracts_at(git, name)
    if last is None:
        result.warnings.append(f"{name} has no contract snapshot; schema not compared")
        return
    old_schema = _major_minor(last.data["schema_version"])
    new_schema = _major_minor(contracts.data["schema_version"])
    if new_schema < old_schema:
        result.errors.append("report schema version went backwards")
    elif new_schema == old_schema and last.schema != contracts.schema:
        result.errors.append(f"report schema differs from {name} without a schema version bump")
    elif new_schema[0] == old_schema[0] and schema_breaks(last.schema, contracts.schema):
        result.errors.append(f"incompatible schema change since {name} needs a new schema MAJOR")
    for rule_id, rule in last.data["rules"].items():
        now = contracts.data["rules"].get(rule_id)
        if now is not None and now["code"] != rule["code"]:
            result.errors.append(f"rule {rule_id} renamed since {name}")
        elif now is None and rule_id not in recorded.data["retired_rules"]:
            result.errors.append(f"rule {rule_id} of {name} is neither present nor retired")
    for rule_id, code in last.data["retired_rules"].items():
        if rule_id in contracts.data["rules"]:
            result.errors.append(f"rule id {rule_id} was retired before {name} and is reused")
        elif recorded.data["retired_rules"].get(rule_id) != code:
            result.errors.append(f"{rule_id}, retired before {name}, left `retired_rules`")


def _check_against_releases(
    root: Path,
    git: Git,
    tags: dict[Version, str],
    version: Version,
    contracts: Contracts,
    recorded: Contracts | None,
    result: CheckResult,
) -> None:
    if recorded is not None and (last := last_tag(tags)):
        _check_against_last(git, last, contracts, recorded, result)
    final = last_tag(tags, final=True)
    last_final = contracts_at(git, final) if final else None
    if final and last_final:
        released = version_from_tag(final)
        changes = compare_with(last_final, contracts, released, root)
        if message := _undecided_message(changes):
            result.errors.append(message)
        for name, now in contracts.data["formats"].items():
            before = last_final.data["formats"][name]
            if format_breaks(before["schema"], now["schema"], name) and (
                now["version"] == before["version"]
            ):
                result.errors.append(f"the {name} file format changed: raise its `version`")
        if message := level_problem(changes, released, version):
            # Before the version is bumped, the change is only a constraint on the next bump.
            if version > released:
                result.errors.append(message)
            elif changes.major:
                result.warnings.append(message)
    result.errors.extend(stage_problems(root, version, contracts, last_final, tags))


def check(root: Path, contracts: Contracts, *, tag: str | None = None) -> CheckResult:
    result = CheckResult()
    version = read_version(root)
    _check_single_source(root, version, result)
    git = Git(root)
    tags: dict[Version, str] = {}
    elsewhere: dict[Version, str] = {}
    if not git.available():
        result.warnings.append("not a git repository with commits: tags not checked")
    else:
        if git.is_shallow():
            message = "shallow clone: fetch full history and tags"
            (result.errors if tag else result.warnings).append(message)
        tags = git.tags()
        elsewhere = {n: t for n, t in git.tags(reachable=False).items() if n not in tags}
        if tags and version < max(tags):
            result.errors.append(f"version goes backwards: {version} < tag {tags[max(tags)]}")
    if tag is not None:
        if version_from_tag(tag) != version:
            result.errors.append(f"tag {tag} does not match version {version} ({tag_for(version)})")
        existing = git.commit_of(f"refs/tags/{tag}") if git.available() else None
        if existing and existing != git.commit_of("HEAD"):
            result.errors.append(f"tag {tag} points at another commit; tags are immutable")
    _check_changelog(root, tags, elsewhere, version, tag, result)
    recorded = _check_snapshots(root, contracts, result)
    if git.available():
        previous = {n: t for n, t in tags.items() if t != tag}
        _check_against_releases(root, git, previous, version, contracts, recorded, result)
    return result


# -- commands ----------------------------------------------------------------


def write_snapshot(root: Path, contracts: Contracts, retire: Sequence[str] = ()) -> None:
    path = root / CONTRACTS_SNAPSHOT
    git = Git(root)
    known = [json.loads(path.read_text(encoding="utf-8"))] if path.is_file() else []
    # The last release also counts, so that deleting the snapshot cannot forget a rule id.
    last = last_tag(git.tags()) if git.available() else None
    if last and (released := contracts_at(git, last)):
        known.append(released.data)
    retired = {k: v for data in known for k, v in data["retired_rules"].items()}
    current = contracts.data["rules"]
    for rule_id, rule in sorted({k: v for data in known for k, v in data["rules"].items()}.items()):
        if rule_id in current or rule_id in retired:
            continue
        if rule_id not in retire:
            raise ReleaseError(f"rule {rule_id} is gone; pass --retire {rule_id} to retire it")
        retired[rule_id] = rule["code"]
    if reused := sorted(set(retired) & set(current)):
        raise ReleaseError(f"retired rule ids cannot be reused: {', '.join(reused)}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_dump({**contracts.data, "retired_rules": retired}), encoding="utf-8")
    (root / SCHEMA_SNAPSHOT).write_text(_dump(contracts.schema), encoding="utf-8")


def _taken(version: Version, tags: dict[Version, str]) -> str:
    """Why a version whose tag exists cannot be used."""
    message = f"tag {tag_for(version)} already exists"
    if version in tags:
        return message
    series = f"{version.major}.{version.minor}"
    return (
        f"{message} outside this branch's history: {series} is maintained on release/{series}. "
        "Prepare the patch there, or `bump minor` here"
    )


def plan_bump(
    root: Path,
    part: str,
    contracts: Contracts,
    *,
    pre: str | None = None,
    day: date | None = None,
) -> tuple[Version, dict[str, str]]:
    """The new version and the new content of every file ``bump`` writes."""
    git = Git(root)
    current = read_version(root)
    released = is_released(root, git, current)
    new = next_version(current, part, pre=pre, released=released)
    tags = git.tags() if git.available() else {}
    if git.available():
        everywhere = git.tags(reachable=False)
        if new in everywhere:
            raise ReleaseError(_taken(new, tags))
        if tags and new <= max(tags):
            raise ReleaseError(f"{new} is not newer than tag {tags[max(tags)]}")
        elsewhere = {n: t for n, t in everywhere.items() if n not in tags}
        sections = parse_changelog(_read(root, CHANGELOG))
        if missing := uncopied_hotfixes(sections, tags, elsewhere):
            raise ReleaseError(f"copy these sections into {CHANGELOG} first: {', '.join(missing)}")
    final = last_tag(tags, final=True)
    previous = contracts_at(git, final) if final else None
    if final and previous:
        released_final = version_from_tag(final)
        changes = compare_with(previous, contracts, released_final, root)
        for problem in (
            _undecided_message(changes),
            level_problem(changes, released_final, new),
        ):
            if problem:
                raise ReleaseError(problem)
    if problems := stage_problems(root, new, contracts, previous, tags):
        raise ReleaseError("; ".join(problems))
    day = day or datetime.now(UTC).date()
    readme = _read(root, README)
    if len(_README_LINE.findall(readme)) != 1:
        raise ReleaseError(f"{README} needs exactly one `Current version:` line")
    files = {
        VERSION_FILE: _VERSION_LINE.sub(f'__version__ = "{new}"', _read(root, VERSION_FILE)),
        README: _README_LINE.sub(rf"\g<1>{new}\g<3>", readme),
        CHANGELOG: release_changelog(_read(root, CHANGELOG), new, day),
    }
    return new, files


def release_commands(version: Version) -> list[str]:
    tag = tag_for(version)
    series = f"release/{version.major}.{version.minor}"
    return [
        f"git add {VERSION_FILE} {README} {CHANGELOG}",
        f"git commit -m 'chore(release): {version}'",
        f"# bring the commit to main (or {series}): push it, or merge a pull request",
        "# when CI has passed for the commit that is now on that branch, check it out and run:",
        f"uv run python build_tools/release.py check --tag {tag}",
        f"git tag -a {tag} -m 'Caliper {semver_for(version)}'",
        f"git push origin {tag}",
    ]


def _cmd_current(root: Path, args: argparse.Namespace) -> int:
    version = read_version(root)
    print(tag_for(version) if args.tag else version)
    return 0


def _cmd_next(root: Path) -> int:
    git = Git(root)
    current = read_version(root)
    tags = git.tags() if git.available() else {}
    last = last_tag(tags)
    level, unconventional = classify_commits(git.messages_since(last))
    for header in unconventional:
        print(f"warning: not a Conventional Commit, ignored: {header}", file=sys.stderr)
    released = is_released(root, git, current)
    final = last_tag(tags, final=True)
    last_final = version_from_tag(final) if final else None
    suggestion = suggest_version(current, level, last_final, released=released)
    if released and suggestion in git.tags(reachable=False):
        # The patch series continues on release/X.Y; this branch moves to the next minor.
        level = "minor"
        suggestion = suggest_version(current, level, last_final, released=released)
    if suggestion is None:
        print(f"nothing to release since {last}", file=sys.stderr)
        return 0
    if not released:
        reason = "not released yet: `bump current`"
    else:
        reason = f"{level} change since {last or 'the first commit'}"
    print(f"{suggestion}  # {tag_for(suggestion)}; {reason}")
    return 0


def _cmd_bump(root: Path, args: argparse.Namespace, contracts: Contracts) -> int:
    day = date.fromisoformat(args.date) if args.date else None
    new, files = plan_bump(root, args.part, contracts, pre=args.pre, day=day)
    for name, content in files.items():
        old = _read(root, name)
        if args.dry_run:
            sys.stdout.writelines(
                difflib.unified_diff(
                    old.splitlines(keepends=True), content.splitlines(keepends=True), name, name
                )
            )
        elif content != old:
            (root / name).write_text(content, encoding="utf-8")
    verb = "would prepare" if args.dry_run else "prepared"
    print(f"\n{verb} {new} ({tag_for(new)}). Nothing was committed, tagged or pushed. Next:")
    for command in release_commands(new):
        print(f"  {command}")
    return 0


def _cmd_check(root: Path, args: argparse.Namespace, contracts: Contracts) -> int:
    result = check(root, contracts, tag=args.tag)
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    for error in result.errors:
        print(f"error: {error}", file=sys.stderr)
    if result.errors:
        return 1
    print(f"release checks passed for {read_version(root)}")
    return 0


def _cmd_notes(root: Path, args: argparse.Namespace) -> int:
    sections = parse_changelog(_read(root, CHANGELOG))
    if args.version:
        text = args.version
        version = version_from_tag(text) if text.startswith("v") else Version(text)
        section = find_section(sections, semver_for(version))
    else:
        version = read_version(root)
        section = find_section(sections, semver_for(version)) or find_section(
            sections, "Unreleased"
        )
    if section is None or not section.body.strip():
        raise ReleaseError("no release notes for that version")
    print(section.body)
    # A final release sums up its pre-releases: most of its users have not seen them.
    for earlier in prereleases_of(sections, version):
        print(f"\n## {earlier.name} ({earlier.date})\n\n{earlier.body}")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="release.py", description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--root", type=Path, help="repository root (default: this checkout)")
    commands = parser.add_subparsers(dest="command", required=True)
    current = commands.add_parser("current", help="print the current version")
    current.add_argument("--tag", action="store_true", help="print the git tag spelling")
    commands.add_parser("next", help="derive the next version from Conventional Commits")
    bump = commands.add_parser("bump", help="set the version and date the changelog")
    bump.add_argument("part", choices=PARTS)
    bump.add_argument("--pre", choices=STAGES, help="open a pre-release (major/minor/patch)")
    bump.add_argument("--date", help="release date YYYY-MM-DD (default: today, UTC)")
    bump.add_argument("--dry-run", action="store_true")
    checker = commands.add_parser("check", help="verify versioning invariants")
    checker.add_argument("--tag", help="the release tag being built")
    notes = commands.add_parser("notes", help="print release notes")
    notes.add_argument("--version")
    snapshot = commands.add_parser("snapshot", help="record the current contracts")
    snapshot.add_argument("--retire", action="append", default=[], metavar="RULE_ID")
    return parser


def main(
    argv: Sequence[str] | None = None, *, contracts: Callable[[], Contracts] = load_contracts
) -> int:
    args = _parser().parse_args(argv)
    root = (args.root or Path(__file__).resolve().parent.parent).resolve()
    try:
        if args.command == "current":
            return _cmd_current(root, args)
        if args.command == "next":
            return _cmd_next(root)
        if args.command == "bump":
            return _cmd_bump(root, args, contracts())
        if args.command == "check":
            return _cmd_check(root, args, contracts())
        if args.command == "notes":
            return _cmd_notes(root, args)
        write_snapshot(root, contracts(), args.retire)
        print(f"wrote {CONTRACTS_SNAPSHOT} and {SCHEMA_SNAPSHOT}")
        return 0
    except (ReleaseError, InvalidVersion, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
