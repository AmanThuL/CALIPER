"""Strict models of ``policy.yaml``, ``languages.yaml`` and ``caliper.arch.yaml``."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from caliper.config.globs import compile_glob, match_any, match_glob
from caliper.schema.v1_1 import (
    METRIC_ABBRS,
    Confidence,
    Criticality,
    EnforcementMode,
    Finding,
    Severity,
)


class RuleBand(StrEnum):
    BLOCK = "BLOCK"
    INCOMPLETE = "INCOMPLETE"
    REVIEW = "REVIEW"
    WARNING = "warning"
    INFO = "info"

    @property
    def severity(self) -> Severity:
        """Severity of a finding in this band (INCOMPLETE causes are not findings)."""
        return {
            RuleBand.BLOCK: Severity.BLOCK,
            RuleBand.INCOMPLETE: Severity.WARNING,
            RuleBand.REVIEW: Severity.REVIEW,
            RuleBand.WARNING: Severity.WARNING,
            RuleBand.INFO: Severity.INFO,
        }[self]


@dataclass(frozen=True)
class RuleSpec:
    """Fixed identity of a rule. Band, enforcement and thresholds live in policy.yaml."""

    rule_id: str
    code: str
    metric: str
    threshold_keys: tuple[str, ...] = ()


_RULES = (
    RuleSpec("PHR-001", "SLOPSQUAT_RISK", "PHR"),
    RuleSpec("PHR-002", "REGISTRY_UNAVAILABLE", "PHR"),
    RuleSpec("PHR-003", "UNKNOWN_API", "PHR"),
    RuleSpec("PHR-004", "TYPOSQUAT_SUSPECT", "PHR", ("max_distance", "top_n")),
    RuleSpec("PHR-005", "NEW_PACKAGE", "PHR", ("min_age_days",)),
    RuleSpec("PHR-006", "UNMAPPED_IMPORT", "PHR"),
    RuleSpec("PHR-007", "UNPROVEN_PACKAGE", "PHR"),
    RuleSpec("SVD-001", "SECURITY_CRITICAL", "SVD"),
    RuleSpec("SVD-002", "SECURITY_HIGH", "SVD"),
    RuleSpec("SVD-003", "SECURITY_MEDIUM", "SVD"),
    RuleSpec("SVD-004", "SECURITY_LOW", "SVD"),
    RuleSpec("SVD-005", "VERIFIED_SECRET", "SVD"),
    RuleSpec("TIR-001", "REWARD_HACK_DETECTED", "TIR"),
    RuleSpec("TIR-002", "ASSERTION_REMOVED", "TIR"),
    RuleSpec("TIR-003", "TEST_SKIPPED", "TIR"),
    RuleSpec("TIR-004", "ORACLE_SUSPECT", "TIR"),
    RuleSpec("TIR-005", "EMPTY_TEST", "TIR"),
    RuleSpec("ARCH-001", "FORBIDDEN_ARCHITECTURE", "AEI"),
    RuleSpec("AEI-001", "LAYER_VIOLATION", "AEI"),
    RuleSpec("AEI-002", "UNSCOPED_CHANGE", "AEI"),
    RuleSpec("ENG-001", "ENGINE_FAILURE", ""),
    RuleSpec("CFG-001", "GOVERNANCE_CHANGE", ""),
    RuleSpec("CFG-002", "EXCLUDED_SOURCE", ""),
    RuleSpec("CFG-003", "OBSCURED_SOURCE", ""),
    RuleSpec("CFG-004", "UNREVIEWED_LINK", ""),
    RuleSpec("MCD-001", "NEW_CYCLE", "MCD"),
    RuleSpec("MCD-002", "EXISTING_CYCLE", "MCD"),
    RuleSpec("COC-001", "COMPLEX_FUNCTION", "CoC", ("max_cognitive",)),
    RuleSpec("COC-002", "ELEVATED_COMPLEXITY", "CoC"),
    RuleSpec("SC-001", "NEW_DUPLICATION", "SC", ("new_duplicated_lines",)),
    RuleSpec("SC-002", "CODE_CLONE", "SC"),
    RuleSpec("DEP-001", "HIGH_COUPLING", "DEP"),
    RuleSpec("GM-001", "GOD_MODULE", "GM", ("growth_loc",)),
    RuleSpec("GM-002", "EXISTING_GOD_MODULE", "GM"),
    RuleSpec("GCR-001", "UNREACHABLE_CODE", "GCR", ("added_unreachable_lines",)),
    RuleSpec("GCR-002", "DEAD_CODE", "GCR"),
    RuleSpec("CHR-001", "HIGH_CHURN", "CHR"),
    RuleSpec("CHR-002", "HOTSPOT_RISK", "CHR"),
    RuleSpec("SSD-001", "CODE_SMELL", "SSD"),
    RuleSpec("TSI-001", "TYPE_ESCAPE", "TSI", ("new_escapes",)),
    RuleSpec("TSI-002", "TYPE_ESCAPE_ADDED", "TSI"),
    RuleSpec("FLOC-001", "LONG_FUNCTION", "FLOC"),
    RuleSpec("NCS-001", "DEEP_NESTING", "NCS"),
    RuleSpec("PRV-001", "TITLE_NOT_CONVENTIONAL", "PRV"),
    RuleSpec("PRV-002", "SCOPE_MISMATCH", "PRV"),
    RuleSpec("PRV-003", "LOW_TEST_RATIO", "PRV"),
)

RULE_CATALOG: MappingProxyType[str, RuleSpec] = MappingProxyType({r.rule_id: r for r in _RULES})


def _glob(value: str) -> str:
    compile_glob(value)
    return value


def _regex(value: str) -> str:
    try:
        re.compile(value)
    except re.error as exc:
        raise ValueError(f"invalid regular expression {value!r}: {exc}") from exc
    return value


Glob = Annotated[str, AfterValidator(_glob)]
Regex = Annotated[str, AfterValidator(_regex)]
PositiveInt = Annotated[int, Field(gt=0)]


class _Config(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, allow_inf_nan=False, validate_default=True
    )


# -- policy ------------------------------------------------------------------


class RuleConfig(_Config):
    band: RuleBand
    enforced: bool = True
    thresholds: dict[str, Annotated[float, Field(ge=0)] | int] = Field(default_factory=dict)


class EnginePolicy(_Config):
    required: bool = True
    criticality: Criticality = Criticality.ADVISORY
    timeout_s: float = Field(default=60.0, gt=0)


class FailMode(StrEnum):
    FAIL_CLOSED = "fail_closed"
    FAIL_OPEN = "fail_open"


class EnforcementPolicy(_Config):
    mode: EnforcementMode = EnforcementMode.ENFORCE
    incomplete_security: FailMode = FailMode.FAIL_CLOSED
    incomplete_advisory: FailMode = FailMode.FAIL_OPEN


class CocSettings(_Config):
    excess_threshold: int = Field(default=15, ge=0)


class ScSettings(_Config):
    min_tokens: PositiveInt = 50
    semantic_enabled: bool = False
    semantic_weight: float = Field(default=1.25, ge=1.0)


class DepSettings(_Config):
    max_fan_out: int = Field(default=15, ge=0)


class ChrSettings(_Config):
    window_days: PositiveInt = 14
    baseline_churn: float = Field(default=0.03, ge=0.0, le=1.0)
    hotspot_window_days: PositiveInt = 90
    hotspot_top_percent: float = Field(default=10.0, gt=0.0, le=100.0)


class SmellRules(_Config):
    """Linter rule codes counted by SSD. Codes in neither list are ignored."""

    major: tuple[str, ...] = ()
    minor: tuple[str, ...] = ()


class SsdSettings(_Config):
    ruff: SmellRules = Field(default_factory=SmellRules)
    biome: SmellRules = Field(default_factory=SmellRules)


class TirSettings(_Config):
    assertion_patterns: tuple[Regex, ...] = ()
    """Extra regexes matching the names of project-specific assertion helpers."""


class PrvSettings(_Config):
    title_pattern: Regex = (
        r"^(build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test)(\([^()\n]+\))?!?: \S.*"
    )
    max_changed_files: PositiveInt = 30
    min_test_to_code_ratio: float = Field(default=0.1, ge=0.0)


class MetricSettings(_Config):
    coc: CocSettings = Field(default_factory=CocSettings)
    sc: ScSettings = Field(default_factory=ScSettings)
    dep: DepSettings = Field(default_factory=DepSettings)
    chr: ChrSettings = Field(default_factory=ChrSettings)
    ssd: SsdSettings = Field(default_factory=SsdSettings)
    tir: TirSettings = Field(default_factory=TirSettings)
    prv: PrvSettings = Field(default_factory=PrvSettings)


class Ecosystems(_Config):
    pypi: tuple[str, ...] = ()
    npm: tuple[str, ...] = ()


class RegistryPolicy(_Config):
    ttl_days: PositiveInt = 7
    live_lookup: bool = True
    request_timeout_s: float = Field(default=5.0, gt=0)
    max_workers: PositiveInt = 8
    cache_dir: str | None = None
    """Directory of the offline Bloom filters; None selects the engine directory."""
    python_env: str | None = None
    """Virtual environment holding the libraries; None detects ``.venv`` or ``venv``."""
    allowlist: Ecosystems = Field(default_factory=Ecosystems)
    """Package names (globs allowed) that are never checked."""
    private_packages: Ecosystems = Field(default_factory=Ecosystems)
    """Name globs served by a private index, e.g. ``acme-*`` or ``@acme/*``."""
    private_indexes: Ecosystems = Field(default_factory=Ecosystems)
    """Index URL prefixes; dependencies pinned to them are treated as private."""


class AdvisoryWeights(_Config):
    p1_struct: float = Field(default=0.30, ge=0.0, le=1.0)
    p2_agentic: float = Field(default=0.25, ge=0.0, le=1.0)
    p3_security: float = Field(default=0.25, ge=0.0, le=1.0)
    p4_integrity: float = Field(default=0.20, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _sum(self) -> AdvisoryWeights:
        total = self.p1_struct + self.p2_agentic + self.p3_security + self.p4_integrity
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"advisory weights must sum to 1.0, got {total}")
        return self


class Limits(_Config):
    max_file_bytes: PositiveInt = 2_000_000


class ThresholdOverride(_Config):
    floc_max: PositiveInt | None = None
    ncs_max_depth: PositiveInt | None = None
    gm_max_loc: PositiveInt | None = None
    gm_max_public_symbols: PositiveInt | None = None


class Policy(_Config):
    """Effective policy: the built-in defaults deep-merged with the repository file."""

    version: Literal[1] = 1
    rules: dict[str, RuleConfig]
    engines: dict[str, EnginePolicy]
    metrics: MetricSettings = Field(default_factory=MetricSettings)
    registry: RegistryPolicy = Field(default_factory=RegistryPolicy)
    enforcement: EnforcementPolicy = Field(default_factory=EnforcementPolicy)
    advisory_weights: AdvisoryWeights = Field(default_factory=AdvisoryWeights)
    limits: Limits = Field(default_factory=Limits)
    exclude: tuple[Glob, ...] = ()
    extend_exclude: tuple[Glob, ...] = ()
    governed_paths: tuple[Glob, ...] = ()
    """Further files whose change raises CFG-001, besides the ones Caliper knows."""
    test_globs: tuple[Glob, ...] = ()
    """Extra test-file globs, added to the per-language ones."""
    include_tests: dict[str, bool]
    """Per metric abbreviation: whether test files are in the metric's input."""
    languages: dict[str, ThresholdOverride] = Field(default_factory=dict)
    """Per-language threshold overrides."""

    @model_validator(mode="after")
    def _check(self) -> Policy:
        if unknown := sorted(set(self.rules) - set(RULE_CATALOG)):
            raise ValueError(f"unknown rule id(s): {', '.join(unknown)}")
        if missing := sorted(set(RULE_CATALOG) - set(self.rules)):
            raise ValueError(f"rule(s) not configured: {', '.join(missing)}")
        for rule_id, rule in self.rules.items():
            spec = RULE_CATALOG[rule_id]
            if set(rule.thresholds) != set(spec.threshold_keys):
                expected = ", ".join(spec.threshold_keys) or "none"
                raise ValueError(f"rule {rule_id}: thresholds must be exactly: {expected}")
            fixed_incomplete = rule_id in ("ENG-001", "PHR-002")
            if fixed_incomplete != (rule.band is RuleBand.INCOMPLETE):
                raise ValueError(f"rule {rule_id}: band {rule.band.value} is not allowed")
        if set(self.include_tests) != set(METRIC_ABBRS):
            raise ValueError(f"include_tests must list exactly: {', '.join(METRIC_ABBRS)}")
        return self

    def rule(self, rule_id: str) -> RuleConfig:
        return self.rules[rule_id]

    def threshold(self, rule_id: str, key: str) -> float:
        return self.rules[rule_id].thresholds[key]

    def engine(self, name: str) -> EnginePolicy:
        """Policy of an engine; unlisted engines are required, advisory, 60 s."""
        return self.engines.get(name) or EnginePolicy()

    def includes_tests(self, abbr: str) -> bool:
        return self.include_tests[abbr]

    def is_excluded(self, path: str) -> bool:
        return match_any(path, self.exclude) or match_any(path, self.extend_exclude)

    def finding(
        self,
        rule_id: str,
        message: str,
        *,
        path: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
        symbol: str | None = None,
        value: int | float | str | None = None,
        threshold: int | float | str | None = None,
        confidence: Confidence = Confidence.HIGH,
        evidence: dict[str, Any] | None = None,
        remediation: str = "",
    ) -> Finding:
        """Build a finding with code, metric and severity taken from the rule."""
        spec = RULE_CATALOG[rule_id]
        return Finding(
            rule_id=rule_id,
            code=spec.code,
            metric=spec.metric,
            severity=self.rules[rule_id].band.severity,
            message=message,
            path=path,
            start_line=start_line,
            end_line=end_line,
            symbol=symbol,
            value=value,
            threshold=threshold,
            confidence=confidence,
            evidence=evidence or {},
            remediation=remediation,
        )


# -- languages ---------------------------------------------------------------


class Applicability(StrEnum):
    MANDATORY = "O"
    OPTIONAL = "Δ"
    NOT_APPLICABLE = "—"


class LanguageStatus(StrEnum):
    ACTIVE = "active"
    DEFERRED = "deferred"


class LanguageThresholds(_Config):
    floc_max: PositiveInt
    ncs_max_depth: PositiveInt
    gm_max_loc: PositiveInt
    gm_max_public_symbols: PositiveInt


class LanguageConfig(_Config):
    display: str
    tier: Annotated[int, Field(ge=1, le=3)]
    status: LanguageStatus
    extensions: tuple[str, ...] = ()
    filenames: tuple[Glob, ...] = ()
    """Globs matched against the file name, for extensionless files."""
    interpreters: tuple[str, ...] = ()
    """Programs that run the language, for extensionless files with a ``#!`` line."""
    matrix: dict[str, Applicability]
    thresholds: LanguageThresholds
    test_globs: tuple[Glob, ...] = ()

    @model_validator(mode="after")
    def _check(self) -> LanguageConfig:
        if set(self.matrix) != set(METRIC_ABBRS):
            raise ValueError(f"matrix must list exactly: {', '.join(METRIC_ABBRS)}")
        if not all(e.startswith(".") and e == e.lower() for e in self.extensions):
            raise ValueError("extensions must be lower case and start with '.'")
        return self


OTHER_LANGUAGE = "other"


class Languages(_Config):
    version: Literal[1] = 1
    languages: dict[str, LanguageConfig]
    other_extensions: tuple[str, ...] = ()
    """Source extensions outside the matrix, reported as unsupported ``other``."""
    other_interpreters: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _unique(self) -> Languages:
        seen: dict[str, str] = {}
        for key, language in self.languages.items():
            for ext in language.extensions:
                if ext in seen:
                    raise ValueError(f"extension {ext} claimed by both {seen[ext]} and {key}")
                seen[ext] = key
        return self

    def detect(self, path: str) -> str | None:
        """Language key of a path, ``other``, or None for files that are not source."""
        name = path.rsplit("/", 1)[-1]
        dot = name.rfind(".")
        suffix = name[dot:].lower() if dot > 0 else ""
        for key, language in self.languages.items():
            if suffix in language.extensions:
                return key
        for key, language in self.languages.items():
            if any(match_glob(name, pattern) for pattern in language.filenames):
                return key
        return OTHER_LANGUAGE if suffix in self.other_extensions else None

    def of_interpreter(self, name: str) -> str | None:
        """Language key of the program named by a ``#!`` line, ``other`` or None."""
        for key, language in self.languages.items():
            if name in language.interpreters:
                return key
        return OTHER_LANGUAGE if name in self.other_interpreters else None

    def is_active(self, key: str | None) -> bool:
        language = self.languages.get(key or "")
        return language is not None and language.status is LanguageStatus.ACTIVE

    def thresholds(self, key: str) -> LanguageThresholds:
        return self.languages[key].thresholds

    def applicability(self, key: str, abbr: str) -> Applicability:
        return self.languages[key].matrix[abbr]


# -- architecture contract ---------------------------------------------------

ContractSeverity = Literal["review", "block"]


class LayerRule(_Config):
    name: str = Field(min_length=1)
    paths: tuple[Glob, ...] = Field(min_length=1)
    may_import: tuple[str, ...] = ()
    """Layers this one may import. A layer may always import itself."""
    severity: ContractSeverity = "review"


class ForbiddenRule(_Config):
    name: str = Field(min_length=1)
    from_paths: tuple[Glob, ...] = Field(alias="from", min_length=1)
    to_paths: tuple[Glob, ...] = Field(default=(), alias="to")
    """Internal files that must not be imported."""
    external: tuple[str, ...] = ()
    """Top-level external module or package names that must not be imported."""
    severity: ContractSeverity = "review"
    message: str = ""

    @model_validator(mode="after")
    def _target(self) -> ForbiddenRule:
        if not self.to_paths and not self.external:
            raise ValueError(f"forbidden rule {self.name!r} needs 'to' or 'external'")
        return self


class CycleScope(_Config):
    name: str = Field(min_length=1)
    paths: tuple[Glob, ...] = Field(min_length=1)
    severity: ContractSeverity = "block"


class CycleRules(_Config):
    severity: ContractSeverity = "review"
    """Severity of any new cycle."""
    forbidden: tuple[CycleScope, ...] = ()
    """A cycle with a member under one of these scopes takes that severity."""


class ScopeRules(_Config):
    paths: tuple[Glob, ...] = ()
    """Task paths used when the change itself declares none."""
    always_allowed: tuple[Glob, ...] = ()
    """Paths that are never counted as unscoped."""


class ArchContract(_Config):
    version: Literal[1] = 1
    layers: tuple[LayerRule, ...] = ()
    """Ordered: a file belongs to the first layer whose paths match it."""
    forbidden: tuple[ForbiddenRule, ...] = ()
    cycles: CycleRules = Field(default_factory=CycleRules)
    scope: ScopeRules = Field(default_factory=ScopeRules)

    @model_validator(mode="after")
    def _check(self) -> ArchContract:
        names = [layer.name for layer in self.layers]
        if len(names) != len(set(names)):
            raise ValueError("layer names must be unique")
        for layer in self.layers:
            if unknown := sorted(set(layer.may_import) - set(names)):
                raise ValueError(f"layer {layer.name!r} may_import unknown layer(s): {unknown}")
        return self

    def layer_of(self, path: str) -> LayerRule | None:
        return next((layer for layer in self.layers if match_any(path, layer.paths)), None)

    def may_import(self, source: LayerRule, target: LayerRule) -> bool:
        return source.name == target.name or target.name in source.may_import
