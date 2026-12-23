"""The ``caliper`` command line.

Results go to stdout, diagnostics to stderr. Every failure is one line and exit code 2;
``--debug`` shows the traceback instead.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from caliper._version import __version__
from caliper.config.loader import load_policy
from caliper.config.models import RULE_CATALOG, ArchContract, Languages, Policy
from caliper.core.pipeline import analyze, analyze_scan, default_base, default_head, is_commit
from caliper.core.redact import repository_name
from caliper.errors import CaliperError, UsageError
from caliper.history.calibration import (
    CalibrationReport,
    Correlation,
    calibrate,
    calibrate_benchmark,
    correlate_outcomes,
    load_benchmark,
)
from caliper.history.dashboard import write_dashboard
from caliper.history.db import (
    DB_SCHEMA_VERSION,
    HistoryDB,
    default_db_path,
    state_dir,
    utc_text,
)
from caliper.history.shadow import ShadowLog, default_shadow_path
from caliper.ingest.context import (
    AnalysisContext,
    build_full_context,
    build_longitudinal_context,
    build_pr_context,
)
from caliper.ingest.gitio import GitRepo
from caliper.ingest.prmeta import MAX_INPUT_BYTES, build_metadata, read_github_event
from caliper.ingest.snapshot import WorktreeSnapshot
from caliper.registry import bloom
from caliper.registry.refresh import RefreshError, refresh
from caliper.report.common import one_line, restricted_to, short_ref, write_atomic
from caliper.report.doctor import diagnose, registry_status, render_doctor, render_registry
from caliper.report.html import render_html
from caliper.report.json_out import render_json
from caliper.report.markdown import render_markdown
from caliper.report.prometheus import render_prometheus
from caliper.report.routing import load_codeowners
from caliper.report.text import render_text
from caliper.schema.sarif import sarif_json
from caliper.schema.v1_1 import (
    METRIC_ABBRS,
    SCHEMA_VERSION,
    EnforcementMode,
    ExitCode,
    Report,
    report_json_schema,
)

Renderer = Callable[[Report, str | None], str]

FORMATS: dict[str, Renderer] = {
    "text": lambda report, _owners: render_text(report),
    "json": lambda report, _owners: render_json(report),
    "sarif": lambda report, _owners: sarif_json(report),
    "markdown": lambda report, owners: render_markdown(report, codeowners=owners),
    "html": lambda report, owners: render_html(report, codeowners=owners),
    "prometheus": lambda report, _owners: render_prometheus(report),
}
_WINDOW = re.compile(r"([1-9]\d{0,4})([dw])?")


def _say(message: str) -> None:
    print(f"caliper: {one_line(message, 1000)}", file=sys.stderr)


# -- argument values ---------------------------------------------------------


def parse_window(text: str) -> int:
    """``14d``, ``2w`` or a number of days."""
    match = _WINDOW.fullmatch(text.strip().lower())
    if match is None:
        raise UsageError(f"invalid window {text!r}: expected a number of days such as 14d or 2w")
    return int(match[1]) * (7 if match[2] == "w" else 1)


def parse_metrics(text: str | None) -> list[str] | None:
    """Comma-separated metric abbreviations in any case."""
    if text is None:
        return None
    known = {abbr.lower(): abbr for abbr in METRIC_ABBRS}
    names = [n.strip().lower() for n in text.split(",") if n.strip()]
    if unknown := sorted(set(names) - set(known)):
        raise UsageError(f"unknown metric(s) {', '.join(unknown)}; known: {','.join(METRIC_ABBRS)}")
    if not names:
        raise UsageError("--metrics needs at least one metric")
    return [abbr for abbr in METRIC_ABBRS if abbr.lower() in names]


def parse_output(spec: str) -> tuple[str | None, Path]:
    """``PATH`` or ``FORMAT=PATH``."""
    name, separator, path = spec.partition("=")
    if separator and name in FORMATS:
        if not path:
            raise UsageError(f"--output {spec}: missing path")
        return name, Path(path)
    return None, Path(spec)


# -- emitting ----------------------------------------------------------------


def _emit(report: Report, args: argparse.Namespace, codeowners: str | None) -> None:
    outputs = [parse_output(spec) for spec in args.output or []]
    for name, path in outputs:
        try:
            write_atomic(path, FORMATS[name or args.format](report, codeowners))
        except OSError as exc:
            raise UsageError(f"cannot write {path}: {exc.strerror or exc}") from exc
        _say(f"wrote {name or args.format} report to {path}")
    # A result redirected to a file still leaves the verdict on the terminal.
    redirected = any(name is None for name, _ in outputs)
    sys.stdout.write(FORMATS["text" if redirected else args.format](report, codeowners))


def _go_offline(ctx: AnalysisContext) -> None:
    registry = ctx.policy.registry.model_copy(update={"live_lookup": False})
    ctx.policy = ctx.policy.model_copy(update={"registry": registry})


def _config_path(value: str | None) -> Path | None:
    return None if value is None else Path(value).resolve()


# -- local records -----------------------------------------------------------


def _commit_time(git: GitRepo, ref: str) -> str | None:
    result = git.run("show", "--no-patch", "--format=%ct", f"{ref}^{{commit}}", check=False)
    if result.returncode != 0:
        return None
    return utc_text(int(result.stdout.split()[-1]))


def _record(report: Report, git: GitRepo, args: argparse.Namespace, *, pr: str = "") -> None:
    """Keep the run for the dashboard and calibration. Never affects the result."""
    if args.no_record:
        return
    if restricted_to(report):
        _say("run not recorded: --metrics limits it, so its verdict is not the gate's")
        return

    def history() -> None:
        with HistoryDB(default_db_path(git.root)) as database:
            database.record(report, commit_time=_commit_time(git, report.head), pr=pr)

    def shadow() -> None:
        if pr and report.enforcement.mode is EnforcementMode.SHADOW:
            ShadowLog(default_shadow_path(git.root)).record_report(report, pr)

    for name, write in (("history", history), ("shadow log", shadow)):
        try:
            write()
        except Exception as exc:  # the verdict stands, whatever went wrong here
            _say(f"run not added to the {name}: {type(exc).__name__}: {exc}")


def _pr_id(text: str) -> str:
    """``42`` and ``#42`` name the same pull request."""
    return f"#{text}" if text.isdecimal() else text


def _event_number(path: str) -> str:
    """The pull request number of a GitHub event payload, already parsed once."""
    with Path(path).open("rb") as handle:
        document = json.loads(handle.read(MAX_INPUT_BYTES))
    pull = document.get("pull_request") if isinstance(document, dict) else None
    number = pull.get("number") if isinstance(pull, dict) else None
    return str(number) if type(number) is int and number > 0 else ""


# -- gate --------------------------------------------------------------------


def _read_body(path: str) -> str:
    try:
        with Path(path).open("rb") as handle:
            data = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise UsageError(f"cannot read body file {path}: {exc.strerror}") from exc
    if len(data) > MAX_INPUT_BYTES:
        raise UsageError(f"body file {path} is larger than {MAX_INPUT_BYTES} bytes")
    return data.decode("utf-8", "replace")


def _cmd_gate(args: argparse.Namespace) -> int:
    git = GitRepo(args.repo)
    event = read_github_event(Path(args.event)) if args.event else None

    base = args.base or (event.base_sha if event else None) or default_base(git)
    if args.head is not None:
        head = None if args.head == "worktree" else args.head
    elif event and event.head_sha and is_commit(git, event.head_sha):
        head = event.head_sha
    else:
        head = default_head(git)

    pr = build_metadata(
        title=args.title,
        body=_read_body(args.body_file) if args.body_file else None,
        scope=args.scope or (),
        plan_file=Path(args.plan) if args.plan else None,
        event=event,
    )
    metrics = parse_metrics(args.metrics)
    ctx = build_pr_context(
        git.root,
        base,
        head,
        pr=pr,
        policy_path=_config_path(args.policy),
        contract_path=_config_path(args.contract),
    )
    assert ctx.base is not None
    where = "worktree (uncommitted changes included)" if head is None else short_ref(ctx.head.label)
    _say(f"base {short_ref(base)} (merge base {short_ref(ctx.base.label)}), head {where}")
    if args.offline:
        _go_offline(ctx)

    # A policy or contract given by path is still governance if the change edits it.
    governed = [
        path.relative_to(git.root).as_posix()
        for path in (_config_path(args.policy), _config_path(args.contract))
        if path is not None and path.is_relative_to(git.root)
    ]
    codeowners = load_codeowners(ctx.base)
    report = analyze(ctx, metrics, shadow=args.shadow, approved=args.approved, governed=governed)
    _emit(report, args, codeowners)
    pr_id = _pr_id(args.pr or (_event_number(args.event) if args.event else ""))
    # Uncommitted states are not part of the project's history.
    if head is not None:
        _record(report, git, args, pr=pr_id)
    if (
        report.enforcement.mode is EnforcementMode.SHADOW
        and not args.no_record
        and not restricted_to(report)
        and (head is None or not pr_id)
    ):
        _say("not added to the shadow log: it needs a committed head and --pr or --event")
    return report.enforcement.exit_code


# -- scan --------------------------------------------------------------------


def _cmd_scan(args: argparse.Namespace) -> int:
    git = GitRepo(args.repo)
    window = parse_window(args.window) if args.window else None
    metrics = parse_metrics(args.metrics)
    policy, contract = _config_path(args.policy), _config_path(args.contract)
    codeowners = None

    def full() -> AnalysisContext:
        return build_full_context(git.root, args.ref, policy_path=policy, contract_path=contract)

    def longitudinal() -> AnalysisContext:
        return build_longitudinal_context(
            git.root, args.ref, window_days=window, policy_path=policy, contract_path=contract
        )

    if window is not None and not args.full:
        ctx = longitudinal()
        if args.offline:
            _go_offline(ctx)
        codeowners = load_codeowners(ctx.head)
        report = analyze(ctx, metrics, shadow=args.shadow)
    elif window is not None:
        ctx, history = full(), longitudinal()
        if args.offline:
            _go_offline(ctx)
            _go_offline(history)
        codeowners = load_codeowners(ctx.head)
        report = analyze_scan(ctx, history, metrics, shadow=args.shadow)
    else:
        ctx = full()
        if args.offline:
            _go_offline(ctx)
        codeowners = load_codeowners(ctx.head)
        report = analyze(ctx, metrics, shadow=args.shadow)
    _emit(report, args, codeowners)
    # A scan of uncommitted changes would be filed under the commit it is not.
    if args.ref or default_head(git) is not None:
        _record(report, git, args)
    return report.enforcement.exit_code


# -- other commands ----------------------------------------------------------


def versions() -> dict[str, str | int]:
    """Every version that decides what a report means (wiki/Versioning-Standard.md)."""
    return {
        "tool": __version__,
        "report_schema": SCHEMA_VERSION,
        "policy": Policy.model_fields["version"].default,
        "architecture_contract": ArchContract.model_fields["version"].default,
        "languages": Languages.model_fields["version"].default,
        "tracking_database": DB_SCHEMA_VERSION,
        "registry_index": bloom.FORMAT_VERSION,
    }


def _cmd_version(args: argparse.Namespace) -> int:
    found = versions()
    if args.json:
        print(json.dumps(found, indent=2, sort_keys=True))
    else:
        print(f"caliper {found['tool']}")
        print(f"report schema {found['report_schema']}")
        print(
            f"policy {found['policy']}, architecture contract {found['architecture_contract']}, "
            f"languages {found['languages']}"
        )
        print(
            f"tracking database {found['tracking_database']}, "
            f"registry index {found['registry_index']}"
        )
    return ExitCode.PASS


def _cmd_schema(_args: argparse.Namespace) -> int:
    print(json.dumps(report_json_schema(), indent=2, sort_keys=True, ensure_ascii=False))
    return ExitCode.PASS


def _cmd_init(args: argparse.Namespace) -> int:
    from caliper.report.scaffold import WORKFLOW_PATH, write_starter_files

    written, kept = write_starter_files(GitRepo(args.repo).root, args.package_spec)
    for path in written:
        print(f"created {path}")
    for path, reason in kept:
        print(f"kept {path}: {reason}")
    if args.package_spec and WORKFLOW_PATH not in written:
        _say(f"--package-spec was not applied: {WORKFLOW_PATH} already exists")
    if written:
        print(
            "Commit these files in their own pull request. The workflow runs in shadow mode: "
            "it reports and blocks nothing."
        )
        if not args.package_spec:
            print(
                "Set the repository variable CALIPER_PACKAGE_SPEC to a pinned source of Caliper "
                "first. Pull requests from forks cannot read it: if you accept them, use "
                "--package-spec instead."
            )
    return ExitCode.PASS


def _cmd_mcp(args: argparse.Namespace) -> int:
    from caliper.mcp.server import serve

    serve(Path(args.repo), offline=args.offline)
    return ExitCode.PASS


def _repo_root(path: str) -> Path | None:
    try:
        return GitRepo(path).root
    except CaliperError:
        return None


def _local_policy(args: argparse.Namespace, root: Path | None) -> Policy:
    """The policy of ``--policy`` or of the working tree, for commands that judge no change."""
    if path := _config_path(args.policy):
        return load_policy(path=path).policy
    return load_policy(WorktreeSnapshot(root) if root else None).policy


def _print_json(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _cmd_doctor(args: argparse.Namespace) -> int:
    root = _repo_root(args.repo)
    found = diagnose(_local_policy(args, root), versions(), root)
    if args.json:
        _print_json(found)
    else:
        sys.stdout.write(render_doctor(found))
    return ExitCode.PASS if found["ok"] else ExitCode.INCOMPLETE


def _cmd_registry_status(args: argparse.Namespace) -> int:
    root = _repo_root(args.repo)
    found = registry_status(_local_policy(args, root), root)
    if args.json:
        _print_json(found)
    else:
        sys.stdout.write(render_registry(found))
    return ExitCode.PASS


def _cmd_registry_refresh(args: argparse.Namespace) -> int:
    root = _repo_root(args.repo)
    read_from = Path(registry_status(_local_policy(args, root), root)["directory"])
    # Writing where a repository's policy points would let it choose the destination.
    destination = Path(args.dest).resolve() if args.dest else None
    try:
        written = refresh(args.ecosystem or ("pypi", "npm"), destination)
    except (RefreshError, OSError) as exc:
        raise UsageError(f"registry refresh failed: {exc}") from exc
    for ecosystem, info in written.items():
        print(f"{ecosystem}: {info['count']} names written to {info['path']}")
        if Path(info["path"]).parent.resolve() != read_from.resolve():
            _say(f"the policy reads filters from {read_from}; pass --dest to write there")
    return ExitCode.PASS


def _shadow_log(args: argparse.Namespace) -> ShadowLog:
    if args.log:
        return ShadowLog(Path(args.log))
    return ShadowLog(default_shadow_path(GitRepo(args.repo).root))


def _cmd_shadow_label(args: argparse.Namespace) -> int:
    if args.rule not in RULE_CATALOG:
        raise UsageError(f"unknown rule id {args.rule}")
    pr = _pr_id(args.pr)
    path = args.path
    root = _repo_root(args.repo)
    # The log is shared for calibration: it holds repository paths only.
    if path and Path(path).is_absolute():
        resolved = Path(path).resolve()
        if root is not None and resolved.is_relative_to(root):
            path = resolved.relative_to(root).as_posix()
        else:
            path = resolved.name
    if not args.repository and root is None:
        raise UsageError("not in a git repository: name the one in the log with --repository")
    repo = args.repository or repository_name(root or Path())
    _shadow_log(args).label(
        pr, args.rule, args.label, fingerprint=args.fingerprint, path=path, repo=repo
    )
    print(f"labelled {args.rule} on {repo} {pr} as {args.label}")
    return ExitCode.PASS


def _cmd_shadow_export(args: argparse.Namespace) -> int:
    count = _shadow_log(args).export(Path(args.file))
    print(f"exported {count} records to {args.file}")
    return ExitCode.PASS


def _cmd_shadow_import(args: argparse.Namespace) -> int:
    log = _shadow_log(args)
    for source in args.file:
        added, present = log.import_from(Path(source))
        print(f"{source}: {added} records added, {present} already present")
    return ExitCode.PASS


def _share(value: float | None, interval: tuple[float, float] | None = None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.2f}" + (f" [{interval[0]:.2f}-{interval[1]:.2f}]" if interval else "")


def _render_calibration(found: CalibrationReport, correlations: list[Correlation]) -> str:
    lines = [f"calibration over {found.prs} PR(s); brackets are 95% intervals"]
    active = [r for r in found.rules if r.alerts or r.missed]
    for stats in (*found.tiers, *active):
        budget = _share(stats.false_alerts_per_100)
        lines.append(
            f"  {stats.name:<8} {stats.status:<18} alerts {stats.alerts:>4} on "
            f"{stats.alerting_prs} PR(s)  "
            f"precision {_share(stats.precision, stats.precision_interval)}  "
            f"recall {_share(stats.recall, stats.recall_interval)}  "
            f"false PRs/100 {budget}"
        )
        lines += [f"           {reason}" for reason in stats.reasons]
    if found.enforce:
        lines.append(f"meet the targets and may be enforced: {', '.join(found.enforce)}")
    if found.do_not_enforce:
        lines.append(f"miss the targets, do not enforce: {', '.join(found.do_not_enforce)}")
    lines += found.notes
    lines += [
        f"  {c.metric} vs {c.outcome}: rho {_share(c.rho)} over {c.samples} commit(s), {c.status}"
        for c in correlations
    ]
    return "\n".join(lines) + "\n"


def _cmd_shadow_report(args: argparse.Namespace) -> int:
    root = _repo_root(args.repo)
    policy = _local_policy(args, root)
    if args.benchmark:
        found = calibrate_benchmark(load_benchmark(Path(args.benchmark)), policy)
    else:
        contents = _shadow_log(args).read()
        if contents.invalid_lines:
            _say(f"{len(contents.invalid_lines)} unreadable line(s) in the shadow log ignored")
        found = calibrate(contents.records, policy, policy_digest=args.policy_digest)
    correlations: list[Correlation] = []
    if args.outcomes:
        with HistoryDB(default_db_path(GitRepo(args.repo).root)) as database:
            correlations = correlate_outcomes(database.runs(), Path(args.outcomes))
    if args.json:
        _print_json(
            {
                "calibration": json.loads(found.to_json()),
                "correlations": [vars(c) for c in correlations],
            }
        )
    else:
        sys.stdout.write(_render_calibration(found, correlations))
    return ExitCode.PASS


def _cmd_dashboard(args: argparse.Namespace) -> int:
    root = GitRepo(args.repo).root
    database_path = Path(args.db) if args.db else default_db_path(root)
    # Inside the git directory by default, so the worktree stays clean.
    destination = Path(args.output) if args.output else state_dir(root) / "dashboard.html"
    with HistoryDB(database_path) as database:
        runs = database.runs()
    write_dashboard(runs, destination)
    print(f"wrote {destination} ({len(runs)} run(s))")
    return ExitCode.PASS


# -- parser ------------------------------------------------------------------


def _analysis_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=sorted(FORMATS), default="text")
    parser.add_argument(
        "--output",
        action="append",
        metavar="[FORMAT=]PATH",
        help="write a report to a file (repeatable); PATH alone uses --format",
    )
    parser.add_argument("--policy", help="policy file to use instead of the repository's")
    parser.add_argument("--contract", help="architecture contract to use")
    parser.add_argument("--metrics", help="comma-separated subset of the metrics")
    parser.add_argument("--offline", action="store_true", help="no live registry lookups")
    parser.add_argument("--shadow", action="store_true", help="report only; always exit 0")
    parser.add_argument(
        "--no-record", action="store_true", help="do not add the run to the local history"
    )


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    # SUPPRESS lets these appear before or after the command without overwriting.
    common.add_argument("-C", "--repo", default=argparse.SUPPRESS, help="repository (default: .)")
    common.add_argument("--debug", action="store_true", default=argparse.SUPPRESS)

    parser = argparse.ArgumentParser(
        prog="caliper",
        parents=[common],
        description="Evidence-first code-quality gate for AI-agent pull requests.",
        epilog=(
            "Exit codes: 0 pass (and always in shadow mode), 1 block, 2 usage or internal "
            "error, 3 incomplete, 4 human review required."
        ),
    )
    parser.add_argument("--version", action="version", version=f"caliper {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def command(name: str, handler: Callable[[argparse.Namespace], int], help_text: str):
        sub = commands.add_parser(name, parents=[common], help=help_text, description=help_text)
        sub.set_defaults(handler=handler)
        return sub

    gate = command("gate", _cmd_gate, "Judge what a change introduces.")
    gate.add_argument("--base", help="base ref (default: event base, else the default branch)")
    gate.add_argument(
        "--head",
        help="head ref or 'worktree' (default: the worktree if it has changes, else HEAD)",
    )
    gate.add_argument(
        "--approved", action="store_true", help="a human signed off the review findings"
    )
    gate.add_argument("--scope", action="append", help="paths the task may change (repeatable)")
    gate.add_argument("--plan", help="plan file declaring the task scope")
    gate.add_argument("--title", help="pull request title")
    gate.add_argument("--body-file", help="file with the pull request description")
    gate.add_argument("--event", help="GitHub Actions event payload ($GITHUB_EVENT_PATH)")
    gate.add_argument("--pr", help="pull request id in the history and shadow log")
    _analysis_options(gate)

    scan = command("scan", _cmd_scan, "Audit the whole repository, optionally with its history.")
    scan.add_argument("--full", action="store_true", help="whole-tree metrics (the default)")
    scan.add_argument(
        "--window",
        help="history window for longitudinal metrics, e.g. 14d; with --full both run",
    )
    scan.add_argument("--ref", help="commit to scan (default: the worktree)")
    _analysis_options(scan)

    mcp = command("mcp", _cmd_mcp, "Serve the Model Context Protocol on stdio.")
    mcp.add_argument("--offline", action="store_true", help="no live registry lookups")
    init = command(
        "init", _cmd_init, "Write a starter policy, contract and shadow-mode CI workflow."
    )
    init.add_argument(
        "--package-spec",
        metavar="SPEC",
        help="pinned source of Caliper to write into the workflow, which pull requests from "
        "forks need (default: the repository variable CALIPER_PACKAGE_SPEC)",
    )
    command("schema", _cmd_schema, "Print the JSON Schema of the report.")
    version = command("version", _cmd_version, "Print tool, report schema and config versions.")
    version.add_argument("--json", action="store_true")

    doctor = command("doctor", _cmd_doctor, "Check engines, tools and offline registry data.")
    doctor.add_argument("--json", action="store_true")
    doctor.add_argument("--policy", help="policy file to use instead of the repository's")

    def group(name: str, help_text: str):
        parent = commands.add_parser(name, parents=[common], help=help_text, description=help_text)
        actions = parent.add_subparsers(dest="action", required=True, metavar="ACTION")

        def action(verb: str, handler: Callable[[argparse.Namespace], int], text: str):
            sub = actions.add_parser(verb, parents=[common], help=text, description=text)
            sub.set_defaults(handler=handler)
            return sub

        return action

    registry = group("registry", "Offline package-name data.")
    refresh_cmd = registry("refresh", _cmd_registry_refresh, "Download the registry name lists.")
    refresh_cmd.add_argument("--ecosystem", action="append", choices=("pypi", "npm"))
    refresh_cmd.add_argument("--dest", help="directory to write (default: the engine cache)")
    refresh_cmd.add_argument("--policy", help="policy file to use instead of the repository's")
    status = registry("status", _cmd_registry_status, "Show the age of the offline data.")
    status.add_argument("--json", action="store_true")
    status.add_argument("--policy", help="policy file to use instead of the repository's")

    shadow = group("shadow", "Shadow-mode telemetry and calibration.")

    def shadow_action(verb: str, handler: Callable[[argparse.Namespace], int], text: str):
        sub = shadow(verb, handler, text)
        sub.add_argument("--log", help="shadow log (default: in the git directory)")
        return sub

    label = shadow_action("label", _cmd_shadow_label, "Record a reviewer's judgement.")
    label.add_argument("pr", help="pull request id, e.g. 42")
    label.add_argument("rule", help="rule id, e.g. PHR-001")
    label.add_argument("label", choices=("agree", "false_alert", "missed"))
    label.add_argument("--fingerprint", help="finding the label is about")
    label.add_argument("--path", help="file of a missed defect")
    label.add_argument(
        "--repository",
        metavar="NAME",
        help="repository name in the log, for a log merged from several (default: this one)",
    )
    export = shadow_action("export", _cmd_shadow_export, "Write the log to a file.")
    export.add_argument("file")
    merge = shadow_action("import", _cmd_shadow_import, "Merge logs exported elsewhere.")
    merge.add_argument("file", nargs="+")
    report = shadow_action("report", _cmd_shadow_report, "Judge rules against SDD targets.")
    report.add_argument("--json", action="store_true")
    report.add_argument("--benchmark", help="labelled corpus (JSONL) instead of the log")
    report.add_argument(
        "--policy-digest",
        metavar="DIGEST",
        help="judge the runs under this policy (a prefix is enough), or 'all'; default: the "
        "most recent policy of each repository",
    )
    report.add_argument("--outcomes", help="CSV of outcomes per commit to correlate")
    report.add_argument("--policy", help="policy file to use instead of the repository's")

    dashboard = command("dashboard", _cmd_dashboard, "Write an HTML page of the tracked runs.")
    dashboard.add_argument("--output", help="file to write (default: in the git directory)")
    dashboard.add_argument("--db", help="tracking database (default: in the git directory)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if reconfigure := getattr(stream, "reconfigure", None):
            reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    args.repo = getattr(args, "repo", ".")
    debug = getattr(args, "debug", False)
    try:
        return int(args.handler(args))
    except KeyboardInterrupt:
        _say("interrupted")
        return 130
    except Exception as exc:
        if debug:
            raise
        if isinstance(exc, CaliperError):
            _say(f"error: {exc}")
        else:
            _say(f"internal error: {type(exc).__name__}: {exc} (rerun with --debug)")
        return ExitCode.ERROR


if __name__ == "__main__":
    sys.exit(main())
