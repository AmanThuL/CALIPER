"""SQLite tracking database of report summaries (DESIGN R2).

Only summaries are stored: identifiers, verdicts, scores, numeric metric values and
finding fingerprints. No messages, evidence or source text reaches the database.
All SQL is parameterised; the schema is versioned with ``PRAGMA user_version``.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from caliper.errors import CaliperError
from caliper.ingest.gitio import GitRepo
from caliper.schema.v1_1 import MetricStatus, Report, Scope, Verdict

__all__ = [
    "DB_SCHEMA_VERSION",
    "Comparison",
    "HistoryDB",
    "MetricRow",
    "Regression",
    "RunRecord",
    "TriggerRow",
    "compare_runs",
    "default_db_path",
    "find_regressions",
    "state_dir",
    "utc_text",
]

# Last second of year 9999: a commit can carry any date, datetime cannot.
_LAST_SECOND = 253_402_300_799

# One entry per schema version; never edit a released one, append the next.
_MIGRATIONS: tuple[tuple[str, ...], ...] = (
    (
        """CREATE TABLE runs (
            id INTEGER PRIMARY KEY,
            run_key TEXT NOT NULL UNIQUE,
            repo TEXT NOT NULL,
            head TEXT NOT NULL,
            base TEXT,
            mode TEXT NOT NULL,
            pr TEXT NOT NULL,
            verdict TEXT NOT NULL,
            effective_verdict TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            schema_version TEXT NOT NULL,
            policy_digest TEXT NOT NULL,
            generated_at TEXT NOT NULL,
            commit_time TEXT NOT NULL,
            sloc INTEGER NOT NULL,
            p1_struct REAL,
            p2_agentic REAL,
            p3_security REAL,
            p4_integrity REAL,
            caliper_index REAL
        )""",
        """CREATE TABLE metrics (
            run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            abbr TEXT NOT NULL,
            status TEXT NOT NULL,
            score REAL,
            numbers TEXT NOT NULL,
            PRIMARY KEY (run_id, abbr)
        )""",
        """CREATE TABLE triggers (
            run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            rule_id TEXT NOT NULL,
            code TEXT NOT NULL,
            band TEXT NOT NULL,
            enforced INTEGER NOT NULL,
            count INTEGER NOT NULL,
            fingerprints TEXT NOT NULL,
            PRIMARY KEY (run_id, rule_id, band)
        )""",
        "CREATE INDEX runs_by_time ON runs (repo, mode, commit_time, id)",
    ),
)
DB_SCHEMA_VERSION = len(_MIGRATIONS)

# Leading columns of `runs` that map one to one onto RunRecord.
_RUN_FIELDS = (
    "id",
    "repo",
    "head",
    "base",
    "mode",
    "pr",
    "verdict",
    "effective_verdict",
    "tool_version",
    "schema_version",
    "policy_digest",
    "generated_at",
    "commit_time",
    "sloc",
)


@dataclass(frozen=True)
class MetricRow:
    status: str
    score: float | None
    numbers: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class TriggerRow:
    rule_id: str
    code: str
    band: str
    enforced: bool
    count: int
    fingerprints: tuple[str, ...] = ()


@dataclass(frozen=True)
class RunRecord:
    id: int
    repo: str
    head: str
    base: str | None
    mode: str
    pr: str
    verdict: str
    effective_verdict: str
    tool_version: str
    schema_version: str
    policy_digest: str
    generated_at: str
    commit_time: str
    """Committer date of ``head`` if the caller supplied it, else ``generated_at``."""
    sloc: int
    pillars: tuple[float | None, float | None, float | None, float | None]
    caliper_index: float | None
    metrics: dict[str, MetricRow]
    triggers: tuple[TriggerRow, ...]


@dataclass(frozen=True)
class Regression:
    kind: str
    """``verdict``, ``trigger``, ``metric`` or ``incomplete``."""
    subject: str
    before: str
    after: str


@dataclass(frozen=True)
class Comparison:
    before: RunRecord
    after: RunRecord
    regressions: tuple[Regression, ...]
    config_changed: bool
    """Tool, schema or policy differ, so differences need not come from the code."""


def state_dir(repo: Path | str) -> Path:
    """Caliper's state directory in the git common dir, shared by all worktrees."""
    git = GitRepo(repo)
    out = git.output("rev-parse", "--git-common-dir").decode("utf-8", "surrogateescape")
    common = Path(out.rstrip("\n"))
    return (common if common.is_absolute() else git.root / common) / "caliper"


def default_db_path(repo: Path | str) -> Path:
    return state_dir(repo) / "history.db"


def utc_text(seconds: int) -> str:
    """ISO 8601 text of a commit date, moved into the years 1970 to 9999."""
    moment = datetime.fromtimestamp(min(max(seconds, 0), _LAST_SECOND), UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_key(report: Report) -> str:
    """Identity of a result: everything except when it was produced and how long it took."""
    document = json.loads(report.to_json(indent=None))
    document.pop("generated_at", None)
    for engine in document.get("engines", []):
        engine.pop("duration_ms", None)
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _numbers(values: dict[str, Any]) -> dict[str, float]:
    return {k: v for k, v in values.items() if isinstance(v, int | float)}


class HistoryDB:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
        except (OSError, sqlite3.Error) as exc:
            raise CaliperError(f"cannot open tracking database {self.path}: {exc}") from exc
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._migrate()
        except sqlite3.Error as exc:
            self._db.close()
            raise CaliperError(f"cannot use tracking database {self.path}: {exc}") from exc
        except CaliperError:
            self._db.close()
            raise

    def __enter__(self) -> HistoryDB:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield self._db
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def _migrate(self) -> None:
        with self._transaction() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > len(_MIGRATIONS):
                raise CaliperError(
                    f"{self.path} has schema version {version}; this Caliper supports "
                    f"up to {len(_MIGRATIONS)}"
                )
            for statements in _MIGRATIONS[version:]:
                for statement in statements:
                    db.execute(statement)
            # PRAGMA takes no parameters; the value is a length, not input.
            db.execute(f"PRAGMA user_version={len(_MIGRATIONS):d}")

    def record(self, report: Report, *, commit_time: str | None = None, pr: str = "") -> bool:
        """Store a report summary. False if the same result is already stored.

        ``commit_time`` is the committer date of the head commit (ISO 8601 UTC, ``Z``),
        which orders backfilled history correctly.
        """
        profile = report.profile
        with self._transaction() as db:
            cursor = db.execute(
                "INSERT INTO runs (run_key, repo, head, base, mode, pr, verdict,"
                " effective_verdict, tool_version, schema_version, policy_digest,"
                " generated_at, commit_time, sloc, p1_struct, p2_agentic, p3_security,"
                " p4_integrity, caliper_index)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT (run_key) DO NOTHING",
                (
                    _run_key(report),
                    report.repo,
                    report.head,
                    report.base,
                    report.mode.value,
                    pr,
                    report.verdict.value,
                    report.enforcement.effective_verdict.value,
                    report.tool_version,
                    report.schema_version,
                    report.config.policy_digest,
                    report.generated_at,
                    commit_time or report.generated_at,
                    report.coverage.sloc,
                    profile.p1_struct,
                    profile.p2_agentic,
                    profile.p3_security,
                    profile.p4_integrity,
                    profile.caliper_index,
                ),
            )
            if cursor.rowcount == 0:
                return False
            run_id = cursor.lastrowid
            db.executemany(
                "INSERT INTO metrics (run_id, abbr, status, score, numbers) VALUES (?, ?, ?, ?, ?)",
                [
                    (run_id, abbr, m.status.value, m.score, json.dumps(_numbers(m.values)))
                    for abbr, m in sorted(report.metrics.items())
                ],
            )
            db.executemany(
                "INSERT INTO triggers (run_id, rule_id, code, band, enforced, count,"
                " fingerprints) VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        t.rule_id,
                        t.code,
                        t.band.value,
                        t.enforced,
                        t.count,
                        json.dumps(t.fingerprints),
                    )
                    for t in report.triggers
                ],
            )
        return True

    def runs(
        self, *, mode: Scope | None = None, repo: str | None = None, limit: int = 1000
    ) -> list[RunRecord]:
        """The latest ``limit`` runs, oldest first."""
        rows = self._db.execute(
            f"SELECT {', '.join(_RUN_FIELDS)}, p1_struct, p2_agentic, p3_security,"
            " p4_integrity, caliper_index FROM runs"
            " WHERE (:mode IS NULL OR mode = :mode) AND (:repo IS NULL OR repo = :repo)"
            " ORDER BY commit_time DESC, id DESC LIMIT :limit",
            {"mode": mode.value if mode else None, "repo": repo, "limit": limit},
        ).fetchall()
        records = []
        for row in reversed(rows):
            run_id = row[0]
            metrics = {
                abbr: MetricRow(status, score, json.loads(numbers))
                for abbr, status, score, numbers in self._db.execute(
                    "SELECT abbr, status, score, numbers FROM metrics"
                    " WHERE run_id = ? ORDER BY abbr",
                    (run_id,),
                )
            }
            triggers = tuple(
                TriggerRow(rule, code, band, bool(enforced), count, tuple(json.loads(prints)))
                for rule, code, band, enforced, count, prints in self._db.execute(
                    "SELECT rule_id, code, band, enforced, count, fingerprints FROM triggers"
                    " WHERE run_id = ? ORDER BY rule_id, band",
                    (run_id,),
                )
            )
            records.append(
                RunRecord(
                    **dict(zip(_RUN_FIELDS, row[:14], strict=True)),
                    pillars=(row[14], row[15], row[16], row[17]),
                    caliper_index=row[18],
                    metrics=metrics,
                    triggers=triggers,
                )
            )
        return records


def compare_runs(before: RunRecord, after: RunRecord, *, min_drop: float = 0.1) -> Comparison:
    """What got worse from ``before`` to ``after``.

    A score regresses when it falls by more than ``min_drop``.
    """
    found: list[Regression] = []
    if Verdict(after.verdict).rank > Verdict(before.verdict).rank:
        found.append(Regression("verdict", "verdict", before.verdict, after.verdict))
    earlier = {t.rule_id for t in before.triggers}
    found.extend(
        Regression("trigger", t.rule_id, "0", str(t.count))
        for t in after.triggers
        if t.rule_id not in earlier
    )
    for abbr, current in sorted(after.metrics.items()):
        previous = before.metrics.get(abbr)
        if previous is None or previous.status != MetricStatus.OK.value:
            continue
        if current.status == MetricStatus.INCOMPLETE.value:
            found.append(Regression("incomplete", abbr, previous.status, current.status))
        elif (
            previous.score is not None
            and current.score is not None
            and previous.score - current.score > min_drop
        ):
            found.append(
                Regression("metric", abbr, f"{previous.score:.2f}", f"{current.score:.2f}")
            )
    changed = (before.tool_version, before.schema_version, before.policy_digest) != (
        after.tool_version,
        after.schema_version,
        after.policy_digest,
    )
    return Comparison(before, after, tuple(found), changed)


def find_regressions(runs: Sequence[RunRecord], *, min_drop: float = 0.1) -> list[Comparison]:
    """Regressions between consecutive tree-wide runs of the same repository and mode.

    PR runs judge different changes, so they are not compared with each other.
    """
    latest: dict[tuple[str, str], RunRecord] = {}
    result = []
    for run in runs:
        if run.mode == Scope.PR_DIFF.value:
            continue
        key = (run.repo, run.mode)
        if previous := latest.get(key):
            comparison = compare_runs(previous, run, min_drop=min_drop)
            if comparison.regressions:
                result.append(comparison)
        latest[key] = run
    return result
