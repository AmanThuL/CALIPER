"""Report schema 1.1: the public, versioned output of every Caliper run.

All models forbid unknown fields. Lists that have no meaningful order are sorted on
construction and again by :meth:`Report.to_json`, so equal inputs serialise equally.
Paths are repository-relative POSIX paths.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from pathlib import Path, PurePath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from caliper._version import __version__

SCHEMA_VERSION = "1.1"

METRIC_ABBRS: tuple[str, ...] = (
    "CoC",
    "SC",
    "MCD",
    "DEP",
    "GM",
    "AEI",
    "CHR",
    "GCR",
    "SSD",
    "PHR",
    "SVD",
    "TIR",
    "FLOC",
    "NCS",
    "TSI",
    "PRV",
)


class Verdict(StrEnum):
    """CI verdict. Precedence is BLOCK > INCOMPLETE > REVIEW > PASS."""

    PASS = "PASS"
    REVIEW = "REVIEW"
    INCOMPLETE = "INCOMPLETE"
    BLOCK = "BLOCK"

    @property
    def rank(self) -> int:
        """Higher wins."""
        return _VERDICT_RANK[self]

    @classmethod
    def highest(cls, verdicts: Iterable[Verdict]) -> Verdict:
        """Return the verdict with the highest precedence, PASS when empty."""
        return max(verdicts, key=lambda v: v.rank, default=cls.PASS)


_VERDICT_RANK = {Verdict.PASS: 0, Verdict.REVIEW: 1, Verdict.INCOMPLETE: 2, Verdict.BLOCK: 3}


class ExitCode(IntEnum):
    """Process exit codes of the gate."""

    PASS = 0
    BLOCK = 1
    ERROR = 2
    INCOMPLETE = 3
    REVIEW = 4


class Severity(StrEnum):
    BLOCK = "block"
    REVIEW = "review"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Lower sorts first (most severe)."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {Severity.BLOCK: 0, Severity.REVIEW: 1, Severity.WARNING: 2, Severity.INFO: 3}


class Scope(StrEnum):
    PR_DIFF = "PR_DIFF"
    FULL_REPO = "FULL_REPO"
    LONGITUDINAL = "LONGITUDINAL"


class Pillar(StrEnum):
    P1_STRUCTURAL = "P1_Struct"
    P2_AGENTIC = "P2_Agentic"
    P3_SECURITY = "P3_Security"
    P4_INTEGRITY = "P4_Integrity"


class MetricStatus(StrEnum):
    OK = "ok"
    NOT_RUN = "not_run"
    """The metric does not execute in this mode or profile."""
    NOT_APPLICABLE = "not_applicable"
    """No file in scope belongs to a language the metric applies to."""
    INCOMPLETE = "incomplete"
    """A required engine or data source failed; the result must not be read as clean."""


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EngineStatus(StrEnum):
    OK = "ok"
    MISSING = "missing"
    CRASHED = "crashed"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"
    """Nothing for the engine to do. Not a failure."""

    @property
    def is_failure(self) -> bool:
        return self not in (EngineStatus.OK, EngineStatus.SKIPPED)


class Criticality(StrEnum):
    SECURITY = "security"
    ADVISORY = "advisory"


class EnforcementMode(StrEnum):
    ENFORCE = "enforce"
    SHADOW = "shadow"


def _clean_text(value: str) -> str:
    """Make undecodable filename bytes (surrogate escapes) safe to serialise as UTF-8."""
    return value.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def _jsonable(value: Any) -> Any:
    """Convert evidence and metric values to deterministic JSON-compatible data."""
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return _clean_text(str(value))
    if isinstance(value, PurePath):
        return _clean_text(value.as_posix())
    if isinstance(value, Mapping):
        return {_clean_text(str(k)): _jsonable(v) for k, v in value.items()}
    if isinstance(value, set | frozenset):
        return sorted((_jsonable(v) for v in value), key=_canonical)
    if isinstance(value, list | tuple):
        return [_jsonable(v) for v in value]
    raise ValueError(f"value of type {type(value).__name__} is not JSON serialisable")


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


_POSITION_KEY_TAILS = frozenset({"line", "lines", "lineno", "column", "col", "offset", "numbers"})
_PATH_LINE_SUFFIX = re.compile(r"(\.[A-Za-z]{1,5}):\d+(?::\d+)?\b")


def _normalise_evidence(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: _normalise_evidence(v)
            for k, v in value.items()
            if k.lower().rsplit("_", 1)[-1] not in _POSITION_KEY_TAILS
        }
    if isinstance(value, list):
        return sorted((_normalise_evidence(v) for v in value), key=_canonical)
    if isinstance(value, str):
        return _PATH_LINE_SUFFIX.sub(r"\1", " ".join(value.split()))
    return value


def compute_fingerprint(
    rule_id: str,
    path: str | None,
    symbol: str | None,
    evidence: Mapping[str, Any] | None = None,
) -> str:
    """Stable identity of a finding.

    Line numbers never take part: evidence keys whose last ``_`` part is a position
    word (``line``, ``lines``, ``column``, ...) are dropped, ``file.py:12`` suffixes
    are stripped, whitespace is collapsed and lists are order-insensitive. Put the
    offending source text (for example under ``snippet``) in evidence when one symbol
    can hold several distinct findings of the same rule.
    """
    payload = [
        rule_id,
        _clean_text(path or ""),
        symbol or "",
        _normalise_evidence(_jsonable(dict(evidence or {}))),
    ]
    return hashlib.sha256(_canonical(payload).encode()).hexdigest()[:32]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Finding(_Model):
    """One piece of evidence. ``fingerprint`` is derived when left empty."""

    rule_id: str = Field(pattern=r"^[A-Z]{2,4}-\d{3}$")
    code: str = Field(pattern=r"^[A-Z0-9_]+$")
    metric: str = ""
    """Metric abbreviation, empty for pipeline rules (ENG-001, CFG-001)."""
    severity: Severity
    message: str
    path: str | None = None
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    symbol: str | None = None
    value: int | float | str | None = None
    threshold: int | float | str | None = None
    confidence: Confidence = Confidence.HIGH
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: str = ""
    fingerprint: str = ""

    @field_validator("path", "symbol", "message", "remediation")
    @classmethod
    def _clean(cls, value: str | None) -> str | None:
        return None if value is None else _clean_text(value)

    @field_validator("evidence", mode="before")
    @classmethod
    def _evidence(cls, value: Any) -> Any:
        return _jsonable(value)

    @model_validator(mode="after")
    def _derive(self) -> Finding:
        if self.end_line is not None:
            if self.start_line is None:
                raise ValueError("end_line requires start_line")
            if self.end_line < self.start_line:
                raise ValueError("end_line precedes start_line")
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(
                self.rule_id, self.path, self.symbol, self.evidence
            )
        return self

    def sort_key(self) -> tuple[Any, ...]:
        return (
            self.severity.rank,
            self.rule_id,
            self.path or "",
            self.start_line or 0,
            self.end_line or 0,
            self.symbol or "",
            self.fingerprint,
            self.message,
        )


class Note(_Model):
    """Informational message that is not a finding (missing input, skipped file, ...)."""

    code: str
    message: str
    metric: str = ""
    path: str | None = None

    @field_validator("path", "message")
    @classmethod
    def _clean(cls, value: str | None) -> str | None:
        return None if value is None else _clean_text(value)

    def sort_key(self) -> tuple[str, str, str, str]:
        return (self.code, self.metric, self.path or "", self.message)


class IncompleteCause(_Model):
    """Why the run is INCOMPLETE."""

    engine: str
    code: str
    """``ENGINE_FAILURE`` (ENG-001), ``REGISTRY_UNAVAILABLE`` (PHR-002) or ``PARSE_ERROR``:
    a file could not be parsed, which a human approval can answer for."""
    criticality: Criticality
    detail: str = ""

    def sort_key(self) -> tuple[str, str, str]:
        return (self.engine, self.code, self.detail)


class Trigger(_Model):
    """A rule that contributed to the verdict."""

    rule_id: str
    code: str
    band: Verdict
    enforced: bool = True
    metric: str = ""
    message: str = ""
    count: int = Field(default=1, ge=1)
    fingerprints: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _sort(self) -> Trigger:
        self.fingerprints = sorted(self.fingerprints)
        return self

    def sort_key(self) -> tuple[int, str]:
        return (-self.band.rank, self.rule_id)


class MetricResult(_Model):
    """Outcome of one metric. ``score`` is None unless ``status`` is ok."""

    abbr: str
    pillar: Pillar
    scope: Scope
    status: MetricStatus = MetricStatus.OK
    score: float | None = Field(default=None, ge=0.0, le=5.0)
    """Advisory 0-5 score. None for sub-metrics, which have no formula."""
    values: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    notes: list[Note] = Field(default_factory=list)
    incomplete: list[IncompleteCause] = Field(default_factory=list)
    """Data-source failures the engine hub does not know about (e.g. PHR-002)."""

    @field_validator("values", mode="before")
    @classmethod
    def _values(cls, value: Any) -> Any:
        return _jsonable(value)

    @model_validator(mode="after")
    def _check(self) -> MetricResult:
        if self.abbr not in METRIC_ABBRS:
            raise ValueError(f"unknown metric abbreviation {self.abbr!r}")
        if self.status is not MetricStatus.OK and self.score is not None:
            raise ValueError(f"metric with status {self.status.value} must not carry a score")
        self._sort()
        return self

    def _sort(self) -> None:
        self.findings = sorted(self.findings, key=Finding.sort_key)
        self.notes = sorted(self.notes, key=Note.sort_key)
        self.incomplete = sorted(self.incomplete, key=IncompleteCause.sort_key)

    @classmethod
    def not_run(
        cls,
        abbr: str,
        pillar: Pillar,
        scope: Scope,
        reason: str,
        status: MetricStatus = MetricStatus.NOT_RUN,
    ) -> MetricResult:
        """Result for a metric that produced no score, with the reason as a note."""
        note = Note(code=status.value.upper(), message=reason, metric=abbr)
        return cls(abbr=abbr, pillar=pillar, scope=scope, status=status, notes=[note])


class EngineInfo(_Model):
    name: str
    version: str | None = None
    status: EngineStatus
    detail: str = ""
    duration_ms: int = Field(default=0, ge=0)
    required: bool = True
    criticality: Criticality = Criticality.ADVISORY


class Enforcement(_Model):
    mode: EnforcementMode = EnforcementMode.ENFORCE
    effective_verdict: Verdict
    exit_code: int = Field(ge=0)
    approved: bool = False
    unenforced_rules: list[str] = Field(default_factory=list)
    """BLOCK rules that fired with ``enforced: false`` and were counted as REVIEW."""

    @model_validator(mode="after")
    def _sort(self) -> Enforcement:
        self.unenforced_rules = sorted(set(self.unenforced_rules))
        return self


class Profile(_Model):
    """Advisory 4-axis profile. Never influences the verdict."""

    p1_struct: float | None = Field(default=None, ge=0.0, le=5.0)
    p2_agentic: float | None = Field(default=None, ge=0.0, le=5.0)
    p3_security: float | None = Field(default=None, ge=0.0, le=5.0)
    p4_integrity: float | None = Field(default=None, ge=0.0, le=5.0)
    caliper_index: float | None = Field(default=None, ge=0.0, le=5.0)
    label: str = "Advisory — Uncalibrated"


class Coverage(_Model):
    """What was and was not analysed at head."""

    total_files: int = 0
    analysed_files: int = 0
    """Files in analysis scope (changed files only in PR_DIFF)."""
    excluded_files: int = 0
    unsupported_files: int = 0
    skipped_files: list[str] = Field(default_factory=list)
    """Supported files that were too large to parse, or failed to parse."""
    links: int = 0
    """Symbolic links and submodules in scope. They are never followed."""
    sloc: int = 0
    languages: dict[str, int] = Field(default_factory=dict)
    """Analysed file count per active language."""
    unsupported_languages: dict[str, int] = Field(default_factory=dict)
    """File count per deferred language (``other`` for languages outside the matrix)."""

    @model_validator(mode="after")
    def _sort(self) -> Coverage:
        self.skipped_files = sorted(self.skipped_files)
        return self


class ConfigInfo(_Model):
    """Provenance of the configuration that produced the report."""

    policy_source: str = "defaults"
    """``defaults``, ``base``, ``head``, ``worktree`` or ``file``."""
    policy_path: str | None = None
    policy_digest: str = ""
    contract_source: str | None = None
    contract_path: str | None = None
    contract_digest: str | None = None


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Report(_Model):
    schema_version: Literal["1.1"] = "1.1"
    tool_version: str = __version__
    generated_at: str = Field(default_factory=_utc_now)
    mode: Scope
    repo: str
    base: str | None = None
    head: str
    verdict: Verdict
    enforcement: Enforcement
    triggers: list[Trigger] = Field(default_factory=list)
    incomplete: list[IncompleteCause] = Field(default_factory=list)
    metrics: dict[str, MetricResult] = Field(default_factory=dict)
    profile: Profile = Field(default_factory=Profile)
    engines: list[EngineInfo] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    notes: list[Note] = Field(default_factory=list)
    coverage: Coverage = Field(default_factory=Coverage)
    config: ConfigInfo = Field(default_factory=ConfigInfo)

    @model_validator(mode="after")
    def _check(self) -> Report:
        for abbr, result in self.metrics.items():
            if abbr != result.abbr:
                raise ValueError(f"metrics key {abbr!r} holds result for {result.abbr!r}")
        self.sort()
        return self

    def sort(self) -> None:
        """Put every unordered list into canonical order (call after mutating lists)."""
        self.triggers = sorted(self.triggers, key=Trigger.sort_key)
        self.incomplete = sorted(self.incomplete, key=IncompleteCause.sort_key)
        self.engines = sorted(self.engines, key=lambda e: e.name)
        self.findings = sorted(self.findings, key=Finding.sort_key)
        self.notes = sorted(self.notes, key=Note.sort_key)
        for result in self.metrics.values():
            result._sort()

    def to_json(self, *, indent: int | None = 2) -> str:
        """Deterministic JSON: sorted keys, canonical list order, UTF-8 text."""
        self.sort()
        return json.dumps(
            self.model_dump(mode="json"),
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )

    @classmethod
    def from_json(cls, data: str | bytes) -> Report:
        return cls.model_validate_json(data)


def report_json_schema() -> dict[str, Any]:
    """JSON Schema (draft 2020-12) of :class:`Report`."""
    schema = Report.model_json_schema(mode="serialization")
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"urn:caliper:report:{SCHEMA_VERSION}",
        **schema,
    }


def export_json_schema(path: Path) -> None:
    """Write :func:`report_json_schema` to ``path``."""
    text = json.dumps(report_json_schema(), indent=2, sort_keys=True, ensure_ascii=False)
    path.write_text(text + "\n", encoding="utf-8")
