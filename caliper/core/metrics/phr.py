"""PHR, package and API hallucination rate (SDD 5.3.1, DESIGN section 7)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any

from caliper.core import scoring
from caliper.ingest.manifests import (
    manifest_kind,
    may_declare_dependencies,
    parse_manifests,
)
from caliper.registry.clients import Status
from caliper.registry.coverage import unverified_sources
from caliper.registry.evidence import Strength
from caliper.schema.v1_1 import (
    EngineStatus,
    Finding,
    IncompleteCause,
    MetricResult,
    MetricStatus,
    Note,
    Pillar,
    Scope,
)

if TYPE_CHECKING:
    from caliper.engines.hub import EngineHub
    from caliper.engines.pyright import ApiData
    from caliper.engines.registry import PackageRecord, RegistryData
    from caliper.ingest.context import AnalysisContext
    from caliper.ingest.manifests import OpenInclude, Problem

_REGISTRY_NAMES = {"pypi": "PyPI", "npm": "npm"}
_NONEXISTENT = {
    Status.ABSENT: "does not exist on {registry}",
    Status.REMOVED: "was removed from {registry} for security; only a placeholder is left",
    Status.QUARANTINED: "is quarantined by {registry}; nothing can be installed",
}
_REMEDIATION = (
    "Do not install or publish anything under this name. Find the package that really "
    "provides the functionality, or remove the dependency. A package from a private index "
    "belongs in registry.private_packages of the policy on the base branch."
)
_CHECK_SOURCE = (
    "Confirm that this package exists and where it is installed from. If it comes from a "
    "private index, list it in registry.private_packages of the policy on the base branch."
)
_INCLUDING = frozenset(
    {"requirements", "constraints", "pyproject.toml", "setup.cfg", "environment.yml"}
)
_MAX_LISTED = 10


def _where(record: PackageRecord) -> list[str]:
    return [f"{x.path}:{x.line}" for x in record.locations[:_MAX_LISTED]]


def _listed(names: list[str]) -> str:
    more = len(names) - _MAX_LISTED
    return ", ".join(names[:_MAX_LISTED]) + (f" and {more} more" if more > 0 else "")


class _Judge:
    def __init__(self, ctx: AnalysisContext, records: list[PackageRecord]) -> None:
        self.ctx = ctx
        self.records = records
        self.findings: list[Finding] = []
        self.notes: list[Note] = []
        self.invented: list[PackageRecord] = []
        self.unproven: list[PackageRecord] = []
        """Names that a person has to confirm (PHR-007)."""
        self.unknown: list[PackageRecord] = []

    def note(self, code: str, message: str, path: str | None = None) -> None:
        self.notes.append(Note(code=code, message=message, metric="PHR", path=path))

    def finding(self, rule_id: str, message: str, record: PackageRecord, **fields: Any) -> None:
        location = record.locations[0]
        evidence = {
            "package": record.name,
            "ecosystem": record.ecosystem,
            "locations": _where(record),
            **fields.pop("evidence", {}),
        }
        self.findings.append(
            self.ctx.finding(
                rule_id,
                message,
                path=location.path,
                start_line=location.line,
                symbol=record.name,
                evidence=evidence,
                **fields,
            )
        )

    def grouped(
        self, rule_id: str, records: list[PackageRecord], text: str, remediation: str
    ) -> None:
        """One finding per lockfile for packages no manifest names."""
        by_file: dict[str, list[PackageRecord]] = {}
        for record in records:
            by_file.setdefault(record.locations[0].path, []).append(record)
        for path, members in sorted(by_file.items()):
            names = sorted(m.name for m in members)
            line = min(m.locations[0].line for m in members)
            self.findings.append(
                self.ctx.finding(
                    rule_id,
                    f"{len(names)} transitive package(s) in {path} {text}: {_listed(names)}",
                    path=path,
                    start_line=line,
                    value=len(names),
                    evidence={"packages": names, "lockfile": path},
                    remediation=remediation,
                )
            )

    def existence(self) -> None:
        transitive: dict[str, list[PackageRecord]] = {"PHR-001": [], "PHR-007": []}
        for record in self.records:
            status = record.lookup.status
            registry = _REGISTRY_NAMES[record.ecosystem]
            if status is Status.UNKNOWN:
                self._unanswered(record, registry)
            elif status is Status.EMPTY:
                self.note(
                    "PACKAGE_WITHOUT_RELEASE",
                    f"{record.name} is registered on {registry} but has nothing to install",
                    record.locations[0].path,
                )
            elif status in _NONEXISTENT or status is Status.UNLISTED:
                rule_id = self._missing(record, registry)
                if rule_id is not None:
                    transitive[rule_id].append(record)
            elif record.imported_as:
                self.note(
                    "UNDECLARED_IMPORT",
                    f"{record.imported_as} is imported but no manifest declares {record.name}",
                    record.locations[0].path,
                )
        text = "do not exist in their registry"
        self.grouped("PHR-001", transitive["PHR-001"], text, _REMEDIATION)
        text = "could not be confirmed to exist in their registry"
        self.grouped("PHR-007", transitive["PHR-007"], text, _CHECK_SOURCE)

    def _unanswered(self, record: PackageRecord, registry: str) -> None:
        if record.explanation.strength >= Strength.KNOWN:
            self.note(
                "PACKAGE_NOT_VERIFIED",
                f"{record.name} ({registry}): {record.explanation.reason}",
                record.locations[0].path,
            )
        else:
            self.unknown.append(record)

    def _missing(self, record: PackageRecord, registry: str) -> str | None:
        """Report a name the registry does not know; the rule if it goes in a group."""
        status, lookup, explanation = record.lookup.status, record.lookup, record.explanation
        what = f"package {record.name!r}"
        if record.imported_as:
            what = f"imported module {record.imported_as!r}"
            if record.imported_as != record.name:
                what += f" ({record.name})"
        if status is Status.UNLISTED:
            reason = f"is not in the {lookup.detail}, which does not list every {registry} package"
        else:
            reason = _NONEXISTENT[status].format(registry=registry)
            if lookup.source == "bloom":
                reason += f" ({lookup.detail})"
            elif lookup.detail == "unpublished":
                reason += " (it was unpublished)"
        # The name of a module says little about the name of its distribution, and a name
        # that an incomplete list lacks may exist.
        certain = status in (Status.REMOVED, Status.QUARANTINED) or (
            status is Status.ABSENT and not record.imported_as
        )
        if explanation.strength >= Strength.KNOWN:
            rule_id, remediation = "PHR-006", "Confirm where this package comes from."
        elif explanation.strength is Strength.NEW or not certain:
            rule_id, remediation = "PHR-007", _CHECK_SOURCE
            self.unproven.append(record)
        else:
            rule_id, remediation = "PHR-001", _REMEDIATION
            self.invented.append(record)
        if record.lockfile_only and rule_id != "PHR-006":
            return rule_id
        but = f", but {explanation.reason}" if explanation.reason else ""
        if not but and record.imported_as and not certain:
            but = ", and no manifest declares it"
        self.finding(
            rule_id,
            f"{what} {reason}{but}",
            record,
            remediation=remediation,
            evidence={"status": status.value},
        )
        return None

    def includes(self, items: list[OpenInclude]) -> None:
        for item in items:
            self.findings.append(
                self.ctx.finding(
                    "PHR-007",
                    f"the requirements include {item.reason}, whose packages are not checked",
                    path=item.path,
                    start_line=item.line,
                    remediation=(
                        "Review the included list, or commit it to the repository so that its "
                        "packages can be checked."
                    ),
                )
            )

    def age(self, now: datetime) -> None:
        minimum = self.ctx.policy.threshold("PHR-005", "min_age_days")
        remediation = "Check the publisher, source repository and release history before use."
        transitive = []
        for record in self.records:
            published = record.lookup.published
            if record.lookup.status is not Status.EXISTS or published is None:
                continue
            age = max(0, (now - published).days)
            if age >= minimum:
                continue
            if record.lockfile_only:
                transitive.append(record)
                continue
            self.finding(
                "PHR-005",
                f"package {record.name!r} was first published {age} day(s) ago",
                record,
                value=age,
                threshold=int(minimum),
                remediation=remediation,
                evidence={"published": published.date().isoformat()},
            )
        text = f"were published less than {int(minimum)} days ago"
        self.grouped("PHR-005", transitive, text, remediation)

    def typosquats(self) -> None:
        distance = int(self.ctx.policy.threshold("PHR-004", "max_distance"))
        remediation = "Check that this is the intended package and not a look-alike."
        transitive = []
        for record in self.records:
            suspect = record.resembles
            if suspect is None:
                continue
            if record.lockfile_only:
                transitive.append(record)
                continue
            self.finding(
                "PHR-004",
                f"package {record.name!r} is {suspect.distance} edit(s) from the popular "
                f"package {suspect.popular!r}",
                record,
                value=suspect.distance,
                threshold=distance,
                remediation=remediation,
                evidence={"resembles": suspect.popular},
            )
        self.grouped("PHR-004", transitive, "resemble popular packages", remediation)


def _api_findings(ctx: AnalysisContext, data: ApiData) -> list[Finding]:
    findings = []
    for item in data.symbols:
        if item.kind == "import":
            message = f"{item.module!r} has no name {item.symbol!r} to import"
        elif item.kind == "module":
            message = f"package {item.module!r} has no module {item.symbol!r}"
        else:
            message = f"module {item.module!r} has no attribute {item.symbol!r}"
        findings.append(
            ctx.finding(
                "PHR-003",
                message,
                path=item.path,
                start_line=item.line,
                symbol=f"{item.module}.{item.symbol}",
                evidence={"snippet": item.snippet},
                remediation=(
                    f"Check the documentation of the installed version of {item.module} "
                    "and use an API it provides."
                ),
            )
        )
    return findings


def _coverage_notes(ctx: AnalysisContext, data: ApiData | None, detail: str) -> Iterable[Note]:
    def note(code: str, message: str) -> Note:
        return Note(code=code, message=message, metric="PHR")

    if any(ctx.language(p) in ("typescript", "javascript") for p in ctx.analysed_files()):
        yield note("API_NOT_CHECKED", "TypeScript and JavaScript API symbols are not checked")
    if data is None:
        if detail:
            yield note("API_NOT_CHECKED", f"Python API symbols were not checked: {detail}")
        return
    if data.unchecked_libraries:
        where = "installed" if data.environment else "available (no virtual environment found)"
        yield note(
            "API_COVERAGE_REDUCED",
            f"API symbols of libraries not {where} were not checked: "
            f"{_listed(data.unchecked_libraries)}",
        )


def _applicable(ctx: AnalysisContext) -> bool:
    if any(ctx.language(p) in ("python", "typescript", "javascript") for p in ctx.analysed_files()):
        return True
    files = ctx.head.files()
    links = {link.path for link in ctx.links}
    paths = {*ctx.changes, *links} if ctx.mode is Scope.PR_DIFF else set(files)
    if any(may_declare_dependencies(p) and not ctx.is_excluded(p) for p in paths):
        return True
    # A list of requirements can have any name; the files that include it tell.
    manifests = [p for p in files if manifest_kind(p) in _INCLUDING and not ctx.is_excluded(p)]
    return bool(paths.intersection(parse_manifests(manifests, ctx.head.read).includes))


def _unread_causes(ctx: AnalysisContext, problems: list[Problem]) -> list[IncompleteCause]:
    """One cause per manifest the change makes or leaves unreadable."""
    by_path: dict[str, list[Problem]] = {}
    for problem in problems:
        by_path.setdefault(problem.path, []).append(problem)
    causes = []
    for path, members in sorted(by_path.items()):
        first = members[0]
        where = f"{path}:{first.line}" if first.line else path
        more = f" and {len(members) - 1} more" if len(members) > 1 else ""
        size = first.reason.startswith("larger than")
        causes.append(
            IncompleteCause(
                engine="registry",
                code="ENGINE_FAILURE" if size else "PARSE_ERROR",
                criticality=ctx.policy.engine("registry").criticality,
                detail=f"cannot read the dependencies in {where}: {first.reason}{more}",
            )
        )
    return causes


@dataclass(frozen=True)
class Phr:
    abbr: str = "PHR"
    pillar: Pillar = Pillar.P3_SECURITY
    scopes: frozenset[Scope] = frozenset({Scope.PR_DIFF, Scope.FULL_REPO})
    engines: tuple[str, ...] = ("registry", "pyright")

    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult:
        elsewhere = [
            Note(code=n.code, message=n.message, metric="PHR", path=n.path)
            for n in unverified_sources(ctx)
        ]
        if not _applicable(ctx):
            result = MetricResult.not_run(
                self.abbr,
                self.pillar,
                ctx.mode,
                "no dependency manifest or Python, TypeScript or JavaScript file in scope",
                MetricStatus.NOT_APPLICABLE,
            )
            return result.model_copy(update={"notes": [*result.notes, *elsewhere]})
        results = hub.run_many(self.engines)
        registry, pyright = results["registry"], results["pyright"]
        complete = not (registry.status.is_failure or pyright.status.is_failure)

        packages: RegistryData | None = registry.data
        judge = _Judge(ctx, packages.packages if packages else [])
        if packages:
            for item in packages.notes:
                judge.note(item.code, item.message, item.path)
        judge.existence()
        if packages:
            judge.age(packages.checked_at)
            judge.includes(packages.open_includes)
        judge.typosquats()

        apis: ApiData | None = pyright.data
        api_findings = _api_findings(ctx, apis) if apis else []
        python = any(ctx.language(p) == "python" for p in ctx.analysed_files())
        detail = pyright.detail if pyright.status is EngineStatus.SKIPPED and python else ""

        causes = _unread_causes(ctx, packages.problems) if packages else []
        complete = complete and not causes
        if judge.unknown:
            names = _listed(sorted(f"{r.name} ({r.ecosystem})" for r in judge.unknown))
            text = f"cannot verify {names}: {judge.unknown[0].lookup.detail}"[:2000]
            settings = ctx.policy.engine("registry")
            if not settings.required:
                judge.note("PACKAGE_NOT_VERIFIED", text)
            else:
                complete = False
                causes.append(
                    IncompleteCause(
                        engine="registry",
                        code="REGISTRY_UNAVAILABLE",
                        criticality=settings.criticality,
                        detail=text,
                    )
                )
        n_apis = len({(f.path, f.symbol) for f in api_findings})
        values = {
            "n_halluc_pkg": len(judge.invented),
            "n_halluc_api": n_apis,
            "n_checked_packages": len(judge.records),
            "n_unproven_packages": len(judge.unproven),
            "n_unverified_packages": len(judge.unknown),
            "api_checked_files": apis.checked_files if apis else 0,
        }
        # A name nobody could confirm weighs like an API nobody could find.
        score = scoring.score_phr(len(judge.invented), n_apis + len(judge.unproven))
        return MetricResult(
            abbr=self.abbr,
            pillar=self.pillar,
            scope=ctx.mode,
            status=MetricStatus.OK if complete else MetricStatus.INCOMPLETE,
            score=score if complete else None,
            values=values,
            findings=judge.findings + api_findings,
            notes=judge.notes + elsewhere + list(_coverage_notes(ctx, apis, detail)),
            incomplete=causes,
        )


METRIC = Phr()
