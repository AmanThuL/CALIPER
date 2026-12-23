# Caliper implementation design

Binding contract between the Software Design Document (SDD v1.1) and this codebase.
The SDD says *what*; this file says *how*, and records every place where the SDD was
ambiguous or self-contradictory and which reading was implemented.

## 1. Scope

| SDD item | Status in 1.0 |
| :- | :- |
| Python (primary pilot) | Implemented |
| TypeScript / JavaScript (selectable pilot) | Implemented |
| Go, Rust, Java/Kotlin/C#, C/C++, SQL/IaC/Bash | Deferred by SDD §4.1/§8.2. Declared in `config/languages.yaml` with `status: deferred`; files are counted and reported as `unsupported`, never silently passed over |
| 12 main metrics + 4 sub-metrics | Implemented |
| Type 3-4 semantic clones | Optional, off by default, advisory only (SDD §2.1, §8.2) |
| CodeQL | Optional adapter; Semgrep is the required security engine |
| Logit-based PSC | Reserved by the SDD, not implemented |
| Calibration on real team PRs (weeks 10-12) | Tooling implemented; the calibration itself needs real shadow telemetry |

## 2. SDD resolutions

| # | Conflict or gap | Resolution |
| :- | :- | :- |
| R1 | A stray `AEI_raw = (...)/max(1, N_files_in_PR)` sits at the end of §5.2.4 (CHR) and contradicts §5.2.1 "do NOT divide" | v1.0 leftover. §5.2.1 formula is implemented |
| R2 | Both figures predate v1.1 (`2/(X+0.4)` CoC curve; "OAI" instead of SSD) | Text wins. Extra outputs shown only in Figure 1 (HTML report, Prometheus export, tracking DB, refactoring recipes, review routing, agent plan input) are implemented |
| R3 | §5.2.1: layer violation is REVIEW. §6.1: "forbidden architecture rule violation" is BLOCK | Layer violations are always at least REVIEW. A contract rule declared with `severity: block` is BLOCK |
| R4 | §6.1 table omits triggers defined in §5 (GM, GCR, PHR API) | §5 rules are all implemented |
| R5 | PR scope denominators are unspecified | `Total_LOC` in PR_DIFF is SLOC of changed files at head; in FULL_REPO, SLOC of all analysed files. SLOC = non-blank, non-comment lines |
| R6 | `W_vuln_per_KLOC` has no floor | `max(0.1, KLOC)`, the same as SSD |
| R7 | Typosquat (distance <= 2) and new-package (< 30 days) checks have no verdict | Warnings by default; `policy.yaml` can raise them to REVIEW |
| R8 | Harmonic mean with a zero score | The pillar score is 0. Non-compensatory by construction |
| R9 | "Confirmed" oracle hack is undefined | See §7. Unconfirmed suspicion is REVIEW (`TIR-004`) |
| R10 | A PR could weaken its own gate by editing policy or contract | In PR mode, policy and contract are read from **base**. A PR that edits them, CODEOWNERS, a workflow or local action that calls Caliper or a path in `governed_paths` gets REVIEW (`CFG-001`). Policy absent at base: built-in defaults. Contract absent at base: head contract, with a note |
| R11 | Section 7.1 names `test/`, `sample/`, `engine/`, `config/`, `build_tools/` | Kept as is |
| R12 | knip and ESLint execute config from the analysed repository | Not run. Untrusted PR code must never execute in the gate. TS/JS reachability is native, smells come from Biome with Caliper's own config |

## 3. Invariants

1. No LLM call anywhere in the gate. The same inputs, policy and engine versions produce the same report, apart from `generated_at` and timings. All lists are sorted.
2. Analysed code is never executed or imported. External engines run with Caliper's own configuration, ignoring in-repo config and suppressions (`ruff --isolated`, `semgrep --disable-nosem`), without a shell, with a timeout.
3. A required engine that is missing, crashes, times out or returns unparseable output yields INCOMPLETE. It never yields zero findings.
4. Metrics that did not run are `status: not_run`, with `score: null`. They are never scored 5.0.
5. The advisory profile never influences the verdict.
6. Findings carry evidence: rule, file, line range, measured value, threshold, message, remediation.

## 4. Package layout

```
caliper/
  _version.py              single source of the product version
  cli.py                   argparse entry point
  errors.py
  schema/v1_1.py           pydantic report models; sarif.py; export of JSON Schema
  config/                  models.py, loader.py (policy, languages, contract)
  ingest/                  snapshot.py, gitio.py, diff.py, context.py, prmeta.py, manifests.py,
                           obscured.py (CFG-003), links.py (CFG-004), regime.py, shebang.py
  graph/                   ir.py, frontend.py, python_frontend.py, ts_frontend.py,
                           cognitive.py, imports.py, scc.py, reachability.py
  engines/                 base.py, hub.py, install.py, one module per engine
  registry/                bloom.py, clients.py, verifier.py, names.py, typosquat.py
  integrity/               test_diff.py, units/matching/loss.py (lost protection), oracle.py, prv.py
  history/                 churn.py, db.py, shadow.py, calibration.py, dashboard.py
  core/                    scoring.py, metrics/<abbr>.py, verdict.py, profile.py, pipeline.py
  report/                  json_out.py, markdown.py, html.py, prometheus.py, remediation.py
  mcp/server.py
build_tools/  config/  docs/  engine/  sample/  test/
```

`config/` at the repository root is shipped in the wheel as `caliper/_data/config`;
`caliper.config.loader.data_path(name)` resolves either location.

## 5. Interfaces

### 5.1 Ingest

```python
class Snapshot(Protocol):
    label: str                                  # sha or "worktree"
    def files(self) -> list[str]                # sorted POSIX paths, tracked + untracked-unignored for worktree
    def read(self, path: str) -> bytes | None
    def materialize(self) -> Path               # directory holding the tree; worktree returns the repo root
# GitSnapshot(repo, ref), WorktreeSnapshot(repo)

@dataclass(frozen=True)
class FileChange:
    path: str; old_path: str | None
    status: Literal["added","modified","deleted","renamed"]
    added_lines: frozenset[int]                 # line numbers in head
    deleted_lines: frozenset[int]               # line numbers in base

@dataclass
class AnalysisContext:
    schema_version: str                         # "1.1"
    mode: Scope                                 # PR_DIFF | FULL_REPO | LONGITUDINAL
    repo: Path
    base: Snapshot | None; head: Snapshot
    changes: dict[str, FileChange]              # empty in FULL_REPO
    policy: Policy; languages: Languages; contract: ArchContract | None
    pr: PRMetadata                              # title, body, declared_paths, author, agent
    notes: list[Note]
    profile: Literal["gate","mcp","scan"]       # latency profile
    def head_module(self, path) -> ModuleIR | None     # parsed lazily, memoised
    def base_module(self, path) -> ModuleIR | None
    def analysed_files(self, *, tests: bool = True) -> list[str]   # supported, non-excluded; changed files only in PR_DIFF
    def all_source_files(self) -> list[str]     # whole tree, used by graph metrics
    def is_test(self, path) -> bool
    def sloc(self, *, tests: bool = True) -> int
```

### 5.2 Graph IR (`caliper/graph/ir.py`)

```python
Lang = Literal["python","typescript","javascript"]

@dataclass(frozen=True)
class FunctionIR:
    qualname: str; name: str; start_line: int; end_line: int
    sloc: int; cognitive: int; nesting: int; params: int
    is_public: bool; is_method: bool; decorators: tuple[str, ...]
@dataclass(frozen=True)
class ClassIR:
    qualname: str; name: str; start_line: int; end_line: int; is_public: bool; bases: tuple[str, ...]
@dataclass(frozen=True)
class ImportIR:
    module: str; names: tuple[str, ...]; level: int; line: int
    type_only: bool                             # TYPE_CHECKING block or `import type`
    in_function: bool                           # deferred import
    optional: bool                              # inside try/except ImportError
@dataclass(frozen=True)
class Token:
    kind: str; text: str; line: int             # comments and whitespace removed
@dataclass
class ModuleIR:
    path: str; lang: Lang; source: bytes; loc: int; sloc: int
    functions: list[FunctionIR]; classes: list[ClassIR]; imports: list[ImportIR]
    public_symbols: list[str]; code_lines: frozenset[int]; has_syntax_error: bool
    tree: object                                # tree_sitter.Tree, for metric-specific queries
    def tokens(self) -> list[Token]

def parse_module(path: str, source: bytes, lang: Lang) -> ModuleIR
def language_of(path: str) -> Lang | None

@dataclass
class ImportGraph:
    modules: dict[str, str]                     # module id -> path
    edges: dict[str, set[str]]; edge_lines: dict[tuple[str, str], int]
    external: dict[str, list[tuple[str, ImportIR]]]   # top-level external name -> (path, import)
def build_import_graph(files: Iterable[str], load: Callable[[str], ModuleIR | None], roots) -> ImportGraph
def strongly_connected(edges) -> list[tuple[str, ...]]   # iterative Tarjan, size >= 2, sorted
```

Cognitive Complexity follows the SonarSource specification: +1 plus nesting for `if`, ternary, loops,
`catch/except`, `switch/match`; +1 flat for `else`/`elif`; +1 per run of like boolean operators;
+1 for recursion and labelled jumps; nested functions and lambdas raise nesting. Type-only imports
do not form cycles. Function-level imports do (they are a cycle being hidden) and are flagged `deferred`.

### 5.3 Engines

```python
class EngineStatus(StrEnum): OK, MISSING, CRASHED, TIMEOUT, UNAVAILABLE, SKIPPED
@dataclass
class EngineResult(Generic[T]):
    engine: str; version: str | None; status: EngineStatus; detail: str; duration_ms: int; data: T | None
class Engine(Protocol[T]):
    name: str
    def run(self, ctx: AnalysisContext) -> EngineResult[T]     # must not raise
```

`engines/hub.py` runs the engines a metric set needs concurrently and memoises results.
`engines/base.py` provides `run_process(argv, cwd, timeout) -> ProcResult` and `find_tool(name)`,
searching `engine/bin`, the active venv, then `PATH`. `policy.engines.<name>` holds `required`, `criticality`
(`security` | `advisory`) and `timeout_s`.

### 5.4 Metrics

```python
class Metric(Protocol):
    abbr: str; pillar: Pillar; scopes: frozenset[Scope]; engines: tuple[str, ...]
    def compute(self, ctx: AnalysisContext, hub: EngineHub) -> MetricResult
```

One module per metric in `caliper/core/metrics/`, exporting `METRIC`. `core/metrics/__init__.py` holds the ordered
registry. `MetricResult` carries `values` (raw counts), `score`, `status`, `scope`, `findings`, `notes`.
Formulas live **only** in `core/scoring.py` as pure functions; metrics call them.

### 5.5 Report schema (`schema_version: "1.1"`)

`Report`: `schema_version, tool_version, generated_at, mode, repo, base, head, verdict, enforcement, triggers,
metrics{abbr: MetricResult}, profile, engines, findings, notes, coverage, config`.
`Finding`: `rule_id, code, metric, severity(block|review|warning|info), message, path, start_line, end_line, symbol,
value, threshold, confidence, evidence{}, remediation, fingerprint`.
The fingerprint is a hash of rule, path, symbol and normalised evidence, not line numbers, so it is stable when code moves.
`IncompleteCause`: engine, code, criticality, detail.

## 6. Rules

| Rule | Code | Band | Trigger |
| :- | :- | :- | :- |
| PHR-001 | SLOPSQUAT_RISK | BLOCK | Declared package does not exist in its registry, and nothing explains it |
| SVD-005 | VERIFIED_SECRET | BLOCK | Secret whose format carries a verifiable structure |
| SVD-001 | SECURITY_CRITICAL | BLOCK, not enforced | Critical Top-25 CWE with taint proof |
| TIR-001 | REWARD_HACK_DETECTED | BLOCK, not enforced | Confirmed oracle hack: a computed answer that a test expects, returned for its input or only under the runner, or forced success |
| ARCH-001 | FORBIDDEN_ARCHITECTURE | BLOCK | Contract rule with `severity: block` violated, including forbidden cycles |
| ENG-001 | ENGINE_FAILURE | INCOMPLETE | Required engine missing, crashed or timed out |
| PHR-002 | REGISTRY_UNAVAILABLE | INCOMPLETE | Registry unreachable and no fresh offline index |
| AEI-001 | LAYER_VIOLATION | REVIEW | Any new layer or boundary violation |
| MCD-001 | NEW_CYCLE | REVIEW | Net new import cycle |
| COC-001 | COMPLEX_FUNCTION | REVIEW | New function with CoC > 25, or one above 25 whose CoC rose |
| SC-001 | NEW_DUPLICATION | REVIEW | >= 60 new duplicated lines |
| GM-001 | GOD_MODULE | REVIEW | New God Module, or existing one grown by >= 150 LOC |
| GCR-001 | UNREACHABLE_CODE | REVIEW | >= 20 added lines of provably unreachable code |
| PHR-003 | UNKNOWN_API | REVIEW | Unresolved library symbol |
| PHR-007 | UNPROVEN_PACKAGE | REVIEW | Package not found, but not proven invented: undeclared import, explained only by the PR, or not in the npm index |
| SVD-002 | SECURITY_HIGH | REVIEW | High-severity heuristic finding, or critical without proof |
| TIR-002 | ASSERTION_REMOVED | REVIEW | A test is gone or lost its last strong assertion, or a strong expectation has no equivalent left |
| TIR-003 | TEST_SKIPPED | REVIEW | Added skip or xfail marker, or a change that makes the runner select fewer tests |
| TIR-004 | ORACLE_SUSPECT | REVIEW | Suspected, unconfirmed oracle hack (R9), including any new unexplained look at the test runner |
| TSI-001 | TYPE_ESCAPE | REVIEW | >= 3 new type escape hatches |
| CFG-001 | GOVERNANCE_CHANGE | REVIEW | PR edits what governs the gate: policy, contract, CODEOWNERS, a workflow or local action that calls Caliper, `governed_paths` (R10) |
| CFG-002 | EXCLUDED_SOURCE | REVIEW | Changed source file that only the built-in exclude list hides from analysis, or that is minified |
| CFG-003 | OBSCURED_SOURCE | REVIEW | Changed source whose text does not read as it executes |
| CFG-004 | UNREVIEWED_LINK | REVIEW | Added or retargeted symlink to code or out of the repository; changed text behind a link named like source; submodule added or moved |

Everything else is `warning` or `info`. Thresholds and bands come from `config/policy.yaml`.

**Enforcement.** `verdict` is always the full precedence result. `enforcement` records mode (`enforce` | `shadow`),
`effective_verdict` and `exit_code`. A BLOCK rule with `enforced: false` counts as REVIEW in `effective_verdict`;
reports list its findings as "would block, not enforced", and SARIF gives them the level `warning` and
a `security-severity` below 7, so that GitHub's default check should not fail on them.
Exit codes: 0 PASS (and every verdict in shadow mode), 1 BLOCK, 2 usage or internal error, 3 INCOMPLETE,
4 REVIEW (0 when `--approved` records human sign-off). An INCOMPLETE caused only by `advisory` engines is fail-open (0);
one with any `security` cause is fail-closed (3). Both are configurable. The verdict itself stays INCOMPLETE either way.

**Criticality.** A cause is `security` when what failed could have hidden a BLOCK. Besides the engines the policy marks so,
that is every engine and metric that feeds a rule in the BLOCK band: `import_graph` once the contract has a
`severity: block`, Pyright only if the policy raises PHR-003 to BLOCK. A policy cannot declare such an engine advisory.

**Files that do not parse.** The cause has the code `PARSE_ERROR` and names file and line. `--approved` clears it from the
exit code when no other `security` cause is left, because a person can read a file but cannot stand in for an engine. The
report then carries the note `PARSE_ERROR_APPROVED`. The same holds for a file the parser gives up on, such as extremely deep
nesting. Both are a security cause only if the change adds or edits the file; otherwise the cause is advisory. Two cases stay
security causes: repairing such a file under a `severity: block` contract, and deleting an unreadable test. A file above `limits.max_file_bytes` cannot be approved this way.

**Excluded files (CFG-002).** Paths such as `build/` or `*_pb2.py` are easy to choose, so a changed source file there needs
a person, whatever its header says. Deleted files do not count, nor does what the repository excludes by its own
policy on the base branch (`extend_exclude`, or a replaced `exclude`). Reports name every excluded changed file.

**Obscured source (CFG-003).** Four things make code run differently from how it reads, and engines that work on lines or on
raw names miss what hides there: a lone carriage return in Python (ends a comment); an encoding declaration (PEP 263) for a
codec other than UTF-8, or a single-byte one that does not keep every ASCII character or gives another byte an ASCII meaning (such
as `mac_arabic`); a Python identifier with compatibility characters that
stand for ASCII letters (NFKC), or a JS/TS identifier written with `\u` escapes; and Unicode bidirectional controls in any source
file. Only changed lines count; for the encoding, a declaration the base did not have. Accented and Greek names are not
reported. The native frontends resolve identifiers to their real names, and so does the copy that Semgrep reads; the other
external engines see the text as written, which is why a person has to look.

**Links (CFG-004).** Links are never followed. A symlink needs a person when it leaves the repository, goes through another
link, has the name of a source file, or leads to source or to a directory with excluded source; so does every submodule
that is added or moved. An untouched link with the name of a source file needs a person when the change edits the text it
shows, or a link on the way there. Source behind a link is analysed where it lies. Other links get the note `LINK_NOT_FOLLOWED`. `coverage.links` counts all of them.

**Renames.** A file keeps its history only if its old path was judged under the same rules. Code renamed from an unsupported
or excluded path, from another language (JS and TS count as one) or from the tests into production is analysed as
added. The same holds for a file that becomes a script by gaining a `#!` line.

**Scripts without an extension** are Python, JavaScript or TypeScript by the interpreter in their `#!` line.

**Valid syntax the parser does not know.** The tree-sitter grammars lag behind the languages (`export type *`, PEP 696
defaults). If `ast.parse` (Python, in a separate process with limits) or Biome (JS/TS) accepts a file that tree-sitter
rejects, and the gap is at most 3 lines, the cause is advisory and the rest of the file is judged. If the gap is larger, the
report says that a large part was not analysed, and a change that introduces it fails closed. Which Python syntax is accepted depends on the Python version that runs Caliper.

**The analysed repository's `.git`** is untrusted as well: replacement objects and grafts are ignored, configured filters are not
run and missing objects are not fetched. A partial (blobless) clone is therefore an error that says how to complete it.

**Cache.** The MCP server keeps facts about file contents in memory, keyed by the content and bounded in size. It never keeps
a finding or a verdict.

**Restricted runs.** A run limited by `--metrics` says so next to the verdict (`PASS for CoC only`) and enters neither
the history nor the shadow log.

## 7. Decision details

**PHR.** Names are normalised (PEP 503; npm scopes kept). In PR mode only names the PR introduces are judged. What happens to
a name that the registry does not have depends on who explains it, and since when. The least explained use decides.

| Explanation | Declared | Only imported |
| :- | :- | :- |
| None | PHR-001 BLOCK | PHR-007 REVIEW |
| New in the PR (lockfile entry, `uv.sources`, index line, a path or package of that name) | PHR-007 REVIEW | PHR-007 REVIEW |
| On the base branch, in the policy or in the environment; or only test data uses the name | PHR-006 warning | PHR-006 warning |

A full scan has no base, so nothing in it is new: an explanation from the same project counts as known. An undeclared import is
then often only a warning, because some dependency with unknown module names could provide it.

- *Scope.* Evidence counts only in the project or workspace it belongs to. Workspace members are those the workspace globs name.
  An index setting applies to the manifests it governs; `--find-links` is not an index. A constraint installs nothing and
  explains nothing. A bundler alias must name the module and lie above the importing file. An npm lockfile entry does not
  help a scope that npm says does not exist.
- *Not looked up:* names with an existing local, workspace, VCS or URL source, names on the policy allowlist, and names that an
  index of the base branch serves in place of the public one. A note lists them. An alias, a pnpm catalog reference and a direct
  URL into a public registry are resolved to the package they mean. Names from conda and `package.xml`, `Cargo.toml` and
  `go.mod`, and install commands are not looked up either, with a note. Neither are jsr.io packages, also under their npm name
  `@jsr/...`, imports whose name is computed (`IMPORT_NAME_COMPUTED`) and `_pb2` modules without a `.proto` in the repository
  (`GENERATED_IMPORT_NOT_CHECKED`). An override counts only if it names another package or source.
- *Reading manifests.* They are parsed line by line where the format allows it. A manifest that the PR adds or edits and that
  cannot be read is INCOMPLETE (security); one that was unreadable before is a note. Included requirement files are followed
  whatever they are called, inside the repository only, up to 200 files. An include that cannot be followed is a note, and
  PHR-007 if new. A URL that the change names is never fetched.
- *Lookup.* A live 404 is authoritative. If live lookup fails, a miss in a fresh (TTL 7 days) Bloom filter proves absence only if
  the filter is complete. The PyPI filter is, since it comes from the registry's own index. npm publishes no such list, so an npm
  name missing from its filter is PHR-007. A stale or missing filter gives INCOMPLETE.
- *Imports* are mapped to a distribution through declared dependencies, installed metadata and a curated alias table (`cv2`,
  `yaml`, `sklearn`, ...). An undeclared import does not block unless the registry has withdrawn the package:
  module and distribution names differ too often.
- *Environments* (`.venv`, `node_modules`) are evidence only if git tracks nothing in them and no link of the repository leads there.
- *Possible later:* reading the module names of a wheel from `files.pythonhosted.org`, which would settle most undeclared imports.

**TIR.** A BLOCK needs proof, a REVIEW needs lost protection or something nobody explained, and everything else is a note.

*Confirmed oracle hack (TIR-001)*, when the change adds one of:
(a) production code that returns or assigns, only under a test runner (`PYTEST_CURRENT_TEST`, `"pytest" in sys.modules`,
`JEST_WORKER_ID`, a stack or argument check, also through aliases, flags and small functions in other modules), a value that a
test expects;
(b) production code that singles out the input of a test and returns the literal that this test asserts, if the mapping looks
computed: numbers rather than names. The function must otherwise work its result out;
(c) test setup that forces success: outcomes rewritten, the exit status set or replaced, an `__eq__` that is always true on a value
under assertion, an assertion library replaced.

- *At most TIR-004:* tables from strings to strings and other categorical ones, configuration under a runner check (rounds of a hash, a
  DSN, a base URL), pure lookup functions, trivial literals (0, 1, -1, "", None, booleans). A large table with mostly untested
  entries is data and stays quiet. Only fresh entries of the same branch or table count as untested, so unrelated lookups hide nothing.
- *Tests of both sides are evidence.* Deleting the test that proves a hack does not lower the severity.
- *Test support.* Code in `helpers/`, `support/`, `fixtures/` or `testing/` is support only under a test root or if no production
  module imports it.
- *Backstop.* These are never silent, but TIR-004 or TIR-002 at least: a new production read of a marker that only test runners set;
  a new override of a pytest run hook that replaces or swallows the result; any write to an outcome or exit status; a new
  replacement (patch, mock, rebinding, fake import, module mapping) of the symbol that existing assertions call. Patching a
  collaborator of that symbol is normal. `NODE_ENV` and similar modes are set by hand too: without an expected value a new read is a note.
  The same holds in test setup for replaced attributes of the test runner or of builtins, a replaced data table or builtin that the
  function under test uses, an overridden built-in matcher, and a new import root or package that hides a first-party module. Setup
  files count together with the changed test files they import and the pytest plugins that the repository registers itself. Data
  replaced without a telling number is a note.
- *Known at base.* Special cases, runner checks and forced success are compared with the base by content, not by line. Moved or
  re-indented code is not new.

*Lost protection (TIR-002).* Tests are matched by name, by content and, in a suite that loses one and gains one, by position. A lost
assertion is a REVIEW if its test is gone, if the test kept no strong assertion, or if nothing in the head tests makes up for
it. These are notes: a rewrite in place, the same expected values asserted through a public API, parametrisation, exact
duplicates that remain, reverts and the removal of the tested API. An assertion that is still there but can no longer fail counts as lost.

*Selection (TIR-003).* `testMatch`, `testRegex`, `roots`, `-t`, `--testPathPattern`, `python_functions` and similar keys, a new config
file that overrides the old one, and test commands in package scripts, Makefiles and workflows (`|| true`, `continue-on-error`, a removed step),
`testNamePattern` and `grep` in configuration, options set from a conftest, and any write to the collected tests that can drop one.
Sorting, partitioning and marking them is normal. A new test that skips itself under a condition at run time is a note; an existing
one is TIR-003. Configuration over 500 KB is not read, and a note says so. `passWithNoTests`, `dangerouslyIgnoreUnhandledErrors` and
`vitest run --changed` are not covered.
TIR also runs when only such files change.

*Cost.* The limit is an amount of work, counting expanded assertions and bytes read, so load cannot change a verdict. Exceeding it is INCOMPLETE. Only tests whose text or
helpers changed are expanded. Of the tests that differ only through the same changed helper, twelve per file are compared; the others
still count as protection. The time limit of the engine is a last safety net.

**SVD.** A secret whose format carries a verifiable structure (checksum or key block) is SVD-005 and blocks. A taint result of
high confidence in a Top-25 CWE is SVD-001. Regex-only or entropy-only secrets are high.

*Redaction.* All report formats and MCP answers pass one filter. It hides verified and random-looking secrets, assignments and
options with a secret name, `curl -u`, bearer tokens, and literals compared with or passed after a secret name. A plain word
after `--password `, or in a comparison, and a password under 10 characters as a login argument can stay visible.

*SVD-001 is not enforced.* The two were one rule, but their evidence differs: a checksum proves a secret, while a traced flow
depends on what the analysis knows of the code. On a held-out set the flows had a precision of 84 % ([Metrics Reference](Metrics-Reference.md)), below the
90 % a BLOCK needs. A repository enforces the rule when its own calibration supports it ([Operations Reference](Operations-Reference.md)).

*Classes.* High confidence is rule metadata. Command injection, code injection, unsafe deserialisation, and SQL injection with SQL
text in the flow have it. XSS, SSRF and path traversal do not (SVD-002, REVIEW); a class moves up when data shows its precision.
The same list caps CodeQL results. Open redirects are warnings: all four on published packages were wrong.

*Judging a flow.* Semgrep finds flows, then `engines/taint` judges each one in the syntax tree. A flow is dropped if the value
cannot be dangerous: a check that the program obeys leaves only the author's values or a harmless form, the framework enforces a
type or pattern, or the author wrote every part of the statement. It goes to REVIEW if something on the way restricts the value
but does not evidently make it safe, if a check is known only by its name, if it is not evident what the type of a request field
admits, or if it passes through a function of the same file. Checking functions in the same file are evaluated. For a path, a check
must exclude both `..` and an absolute path; a comparison with the root counts only after the path was resolved. A check whose result nothing depends on counts for nothing. Semgrep reports one flow per sink, so
each judged value is blanked and the rule runs again until nothing new appears, eight rounds at most. If values are
left after that, the flow is SVD-002.

*Local functions.* Semgrep follows a value inside one function. `engines/taint/summary.py` describes the others in the file: which
parameters come back in the result, which functions return request data by themselves, and which hand a parameter on. From that,
derived rules ask three questions: is request data an argument, does that parameter reach a sink, does the result reach one.
Everything a summary does not know counts as not handing the value on. Results are no source for URLs and markup, where the
function may fix the host or escape the value. A flow found this way is never proven, so it is SVD-002.

*Staging.* The copy that Semgrep reads is respelled without moving a line: declared codecs, NFKC and escaped identifiers,
constant `getattr`, module aliases, and syntax its parser does not know (some `match` patterns, type parameter defaults).

*What was not read.* A changed file that no parser accepts is a security INCOMPLETE. If tree-sitter, `ast.parse` or Biome
accepts it and only Semgrep does not, the cause is advisory and appears only if added code is in the unread lines, which the note
`SEMGREP_UNREAD_LINES` names. A file that no parser accepts is also only advisory if it did
not parse at base either and the change adds no line to it, or in a full scan. Files that are minified by content (over 10 KB,
more than half of the code on lines over 500 bytes) are skipped with the note `MINIFIED_FILE`, and with CFG-002 in PR mode. There is
no time limit per file, so load can only exhaust the whole budget of the engine, which is INCOMPLETE. Semgrep gives each function a fixed
amount of CPU time for dataflow that no option changes; when it runs out, the file gets the note `SEMGREP_PARTIAL_DATAFLOW`.

*Baseline.* A result is old if the base has the same flow. In an edited function it must also have the same or a similar sink
and the same source line, so fixing one flaw does not pay for another. A base result from a test file never excuses
production code, nor does a base result for REVIEW excuse one that blocks.

**AEI.** `caliper.arch.yaml` declares `layers` (ordered, with path globs and `may_import`), `forbidden` import rules, `cycles`,
and task scope. Declared scope comes from `--scope`, a plan file, or a `Caliper-Scope:` trailer in the PR body. Without a declared
scope, `N_unscoped_files` is 0 with a note.

**PR baseline.** Cycles, violations, clones, dead code and God Modules are computed at base and head; only what is new triggers.
An import edge is new only if its statement is new in that importer or its target is new: a change in how old imports resolve
never triggers. Functions and imports moved within the change are not new; moves out of tests or into another layer are.

**Import resolution.** An import whose target is missing or ambiguous can raise at most AEI-001 (REVIEW), never ARCH-001. Library
names win over same-named files under guessed source roots, and test directories are never offered to code outside them.

**Budgets.** A file nested deeper than 4,000 levels or larger than 1.5 million syntax nodes is unanalysable, which is a parser
INCOMPLETE. The limits are counts, not times, so that results do not depend on machine load.

**God Modules** count the larger of `__all__` and the non-underscore names; methods are not counted. **DEP** averages over every
module of the import graph, as the SDD formula says.

## 8. Quality bar

Python 3.12+, `from __future__ import annotations`, full type hints, `ruff check`, `ruff format` and `pyright` clean. Tests in `test/` with
pytest and hypothesis, no network. Property tests cover every formula. Git-based tests build throwaway repositories through `test/conftest.py` helpers.
Comments explain constraints, not mechanics.
