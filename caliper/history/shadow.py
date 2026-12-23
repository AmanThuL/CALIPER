"""Shadow-mode telemetry: what the gate would have done, and what reviewers said.

An append-only JSONL file with two record types: ``run`` (one per ``gate --shadow``)
and ``label`` (one per reviewer judgement). Records carry identifiers, fingerprints and
paths only, never messages, evidence, symbols or source text, so the file can be
shared. Of several labels for one finding the one given last (``at``) counts.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, model_validator

from caliper.errors import CaliperError, UsageError
from caliper.history.db import state_dir
from caliper.schema.v1_1 import Report, Severity, Verdict

__all__ = [
    "Alert",
    "Label",
    "ShadowContents",
    "ShadowLabel",
    "ShadowLog",
    "ShadowRecord",
    "ShadowRun",
    "default_shadow_path",
    "run_record",
]

Label = Literal["agree", "false_alert", "missed"]
_MAX_LINE = 1_000_000

PrId = Annotated[str, Field(pattern=r"^[A-Za-z0-9._#/:-]{1,200}$")]
RuleId = Annotated[str, Field(pattern=r"^[A-Z]{2,4}-\d{3}$")]
Fingerprint = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
ShortText = Annotated[str, Field(max_length=200)]
PathText = Annotated[str, Field(max_length=1000)]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Alert(_Record):
    rule_id: RuleId
    severity: Severity
    fingerprint: Fingerprint
    path: PathText | None = None


class ShadowRun(_Record):
    type: Literal["run"] = "run"
    repo: ShortText = ""
    """Repository name: pull request numbers repeat across repositories."""
    pr: PrId
    head: ShortText
    base: ShortText | None = None
    generated_at: ShortText
    tool_version: ShortText
    schema_version: ShortText
    policy_digest: ShortText = ""
    verdict: Verdict
    effective_verdict: Verdict
    findings: tuple[Alert, ...] = ()


class ShadowLabel(_Record):
    type: Literal["label"] = "label"
    repo: ShortText = ""
    pr: PrId
    rule_id: RuleId
    label: Label
    fingerprint: Fingerprint | None = None
    path: PathText | None = None
    at: ShortText | None = None

    @model_validator(mode="after")
    def _fingerprint(self) -> ShadowLabel:
        if self.label != "missed" and self.fingerprint is None:
            raise ValueError(f"a {self.label} label needs the fingerprint of the finding")
        return self


ShadowRecord = ShadowRun | ShadowLabel
_ADAPTER: TypeAdapter[ShadowRecord] = TypeAdapter(
    Annotated[ShadowRecord, Field(discriminator="type")]
)


@dataclass(frozen=True)
class ShadowContents:
    records: tuple[ShadowRecord, ...]
    invalid_lines: tuple[int, ...] = ()
    """Numbers of lines that are not valid records, for example one cut off by a crash."""


def default_shadow_path(repo: Path | str) -> Path:
    return state_dir(repo) / "shadow.jsonl"


def run_record(report: Report, pr: str) -> ShadowRun:
    return ShadowRun(
        repo=report.repo,
        pr=pr,
        head=report.head,
        base=report.base,
        generated_at=report.generated_at,
        tool_version=report.tool_version,
        schema_version=report.schema_version,
        policy_digest=report.config.policy_digest,
        verdict=report.verdict,
        effective_verdict=report.enforcement.effective_verdict,
        findings=tuple(
            Alert(rule_id=f.rule_id, severity=f.severity, fingerprint=f.fingerprint, path=f.path)
            for f in report.findings
        ),
    )


def _line(record: ShadowRecord) -> str:
    return record.model_dump_json(exclude_none=True)


class ShadowLog:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def _append(self, records: Iterable[ShadowRecord]) -> None:
        payload = "".join(_line(r) + "\n" for r in records).encode("utf-8")
        if not payload:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                size = os.fstat(fd).st_size
                # Do not glue a record onto a line that a crash left unfinished.
                if size and os.pread(fd, 1, size - 1) != b"\n":
                    payload = b"\n" + payload
                view = memoryview(payload)
                while view:
                    view = view[os.write(fd, view) :]
            finally:
                os.close(fd)
        except OSError as exc:
            raise CaliperError(f"cannot write shadow log {self.path}: {exc}") from exc

    def record_report(self, report: Report, pr: str) -> None:
        try:
            record = run_record(report, pr)
        except ValidationError as exc:
            raise UsageError(f"invalid shadow record: {exc.errors()[0]['msg']}") from exc
        self._append([record])

    def label(
        self,
        pr: str,
        rule_id: str,
        label: Label,
        *,
        fingerprint: str | None = None,
        path: str | None = None,
        at: str | None = None,
        repo: str = "",
    ) -> None:
        """Record a reviewer judgement, dated now unless ``at`` (ISO 8601 UTC) is given.

        ``repo`` is the repository name that the runs of ``pr`` were recorded with.
        """
        try:
            record = ShadowLabel(
                repo=repo,
                pr=pr,
                rule_id=rule_id,
                label=label,
                fingerprint=fingerprint,
                path=path,
                at=at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
        except ValidationError as exc:
            problem = exc.errors()[0]
            raise UsageError(f"invalid label: {problem['loc']}: {problem['msg']}") from exc
        self._append([record])

    def read(self) -> ShadowContents:
        """Every valid record in file order; an absent file is empty."""
        records: list[ShadowRecord] = []
        invalid: list[int] = []
        try:
            with self.path.open("rb") as handle:
                number = 0
                while line := handle.readline(_MAX_LINE):
                    number += 1
                    if not line.strip():
                        continue
                    try:
                        records.append(_ADAPTER.validate_json(line))
                    except ValidationError:
                        invalid.append(number)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise CaliperError(f"cannot read shadow log {self.path}: {exc}") from exc
        return ShadowContents(tuple(records), tuple(invalid))

    def export(self, destination: Path | str) -> int:
        """Write the valid records to a new file. Returns how many."""
        records = self.read().records
        try:
            Path(destination).write_text(
                "".join(_line(r) + "\n" for r in records), encoding="utf-8"
            )
        except OSError as exc:
            raise CaliperError(f"cannot write {destination}: {exc}") from exc
        return len(records)

    def import_from(self, source: Path | str) -> tuple[int, int]:
        """Append the records of another log that are not here yet.

        Returns (added, already present). A source with an invalid line is rejected whole.
        """
        if not Path(source).is_file():
            raise UsageError(f"no such file: {source}")
        incoming = ShadowLog(source).read()
        if incoming.invalid_lines:
            raise UsageError(f"{source}: invalid record on line {incoming.invalid_lines[0]}")
        present = {_line(r) for r in self.read().records}
        fresh = []
        for record in incoming.records:
            if (key := _line(record)) not in present:
                present.add(key)
                fresh.append(record)
        self._append(fresh)
        return len(fresh), len(incoming.records) - len(fresh)
