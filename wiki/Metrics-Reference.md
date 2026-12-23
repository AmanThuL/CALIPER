# Metrics, formulas and thresholds

12 metrics and 4 sub-metrics (FLOC, NCS, TSI, PRV). Formulas are implemented once, in
`caliper/core/scoring.py`; thresholds and rule bands are in `config/policy.yaml` and, for size
limits, `config/languages.yaml`.

**Scores never decide anything.** The verdict comes only from rules. All thresholds, weights and
curves below are uncalibrated.

**Evidence tiers** (sources in [Research Behind the Metrics](Research-Behind-The-Metrics.md)):

- **F**: a published finding motivates the metric.
- **C**: a conceptual framework motivates it.
- **H**: Caliper heuristic, uncalibrated. Every number on this page is H, whatever motivates the
  metric.

**Scope.** `PR` judges a change (`caliper gate`), `FULL` the whole tree (`caliper scan`), `HIST`
git history (`caliper scan --window`). In PR mode a rule fires only for what the change
introduces, and line totals cover the changed files at head. `LOC` means non-blank, non-comment
lines.

## Summary

| Metric | Pillar | Scope | Engine | Gate rules | Tier |
| :- | :- | :- | :- | :- | :- |
| CoC, cognitive complexity | Structure | PR, FULL | Tree-sitter | COC-001 REVIEW | F + H |
| SC, clone ratio | Structure | PR, FULL | native detector, PMD-CPD if installed | SC-001 REVIEW | F + H |
| MCD, import cycles | Structure | PR, FULL | import graph, Tarjan | MCD-001 REVIEW, ARCH-001 BLOCK | H |
| DEP, coupling | Structure | PR, FULL | import graph | none | H |
| GM, God Module | Structure | PR, FULL | Tree-sitter | GM-001 REVIEW | H |
| AEI, entropy index | Agentic drift | PR | import graph, contract | AEI-001 REVIEW, ARCH-001 BLOCK | C + H |
| CHR, 14-day churn | Agentic drift | HIST | git | none | F + H |
| GCR, dead code | Agentic drift | PR, FULL | reachability, Vulture | GCR-001 REVIEW | F + H |
| SSD, smell density | Agentic drift | PR, FULL | Ruff, Biome | none | F + H |
| PHR, hallucinated packages and APIs | Security | PR, FULL | registry, Pyright | PHR-001 BLOCK, PHR-002 INCOMPLETE, PHR-003, PHR-007 REVIEW | F + H |
| SVD, vulnerability density | Security | PR, FULL | Semgrep, secret scanner | SVD-005 BLOCK, SVD-001 BLOCK (not enforced), SVD-002 REVIEW | F + H |
| TIR, test integrity | Integrity | PR | test and oracle analysis | TIR-001 BLOCK (not enforced), TIR-002/003/004 REVIEW | F + H |
| FLOC, function length | Structure | PR, FULL | Tree-sitter | none | H |
| NCS, nesting depth | Structure | PR, FULL | Tree-sitter | none | H |
| TSI, type escape hatches | Agentic drift | PR, FULL | Tree-sitter, tsc if available | TSI-001 REVIEW | H |
| PRV, PR description and scope | Integrity | PR | PR metadata | none | F + H |

## Structure

### CoC

Cognitive Complexity as specified by SonarSource. A function includes its nested functions.

```
e_i   = max(0, CoC_i - 15)
R     = 0.60 * (max e_i / 15) + 0.40 * (10 * sum e_i / max(100, LOC))
score = 5 * exp(-0.45 * R)
```

- COC-001 (REVIEW): a new function with CoC > 25, or one above 25 that became more complex. A
  moved, renamed or edited function keeps its history as long as half of its lines remain.
- COC-002 (info): any other function above 15.

### SC

Token clones of at least 50 tokens: Type 1 (as written) and Type 2 (identifiers and literals
normalised). Imports and short repeated runs are ignored. A Type 2 match counts only if at least a
quarter of its tokens are on lines that do something (control flow, computation, calls on values),
so declarations and data tables must match as written to count.

```
X     = (L_T12 + 1.25 * L_T34) / max(1, LOC)
score = max(0, 5 - 20 * X)
```

`L_T34` comes from an optional syntax-tree similarity stage, off by default
(`metrics.sc.semantic_enabled`). It only affects the score.

- SC-001 (REVIEW): the change adds 60 or more duplicated lines that were not duplicated at base.
- SC-002 (info): each clone pair.

### MCD

Strongly connected components of two or more modules in the runtime import graph. Type-only
imports do not count; imports inside functions do.

```
score = 5 * exp(-0.65 * N_cycles)
```

- MCD-001 (REVIEW): a cycle that continues no cycle of the base.
- ARCH-001 (BLOCK): a new cycle where the contract sets `severity: block`.
- MCD-002 (info): existing cycles.

### DEP

`Ce` is a module's internal fan-out, `Ca` its fan-in.

```
c_m   = max(0, Ce(m) - 15)
R     = 0.5 * (max c_m / 15) + 0.5 * (sum c_m / max(1, N_modules))
score = 5 * exp(-0.50 * R)
```

- DEP-001 (warning): fan-out above 15; in PR mode only if the change raised it.

### GM

A God Module has more than 600 LOC **and** more than 20 public symbols (per language, in
`config/languages.yaml`).

```
score = max(0, 5 - 12.5 * LOC_in_God_Modules / max(1, LOC))
```

- GM-001 (REVIEW): the change creates one, or grows one by 150 LOC or more.
- GM-002 (info): an existing one.

### FLOC and NCS

No score. FLOC-001 (warning): a touched function over 60 LOC (80 is configured for the deferred
Java and C families). NCS-001 (warning): control statements nested more than 4 deep.

## Agentic drift

### AEI

Counts against `caliper.arch.yaml`, never divided by the number of files, so touching more files
cannot dilute a violation.

```
penalty = 3.0 * N_layer_violations + 2.0 * N_new_cycles + 0.5 * N_unscoped_files
score   = 5 * exp(-0.35 * penalty)
```

- AEI-001 (REVIEW): a new layer or forbidden-import violation, one per importer and target.
- ARCH-001 (BLOCK): the broken rule is declared `severity: block`.
- AEI-002 (warning): a file changed outside the declared scope (`--scope`, `--plan`, or a
  `Caliper-Scope:` line in the PR body). Without a declared scope nothing is counted.

Without a contract only cycles and scope are counted, with a note.

### CHR

Lines reworked within 14 days of being written, over the lines added in the window. Recent lines
whose 14 days are not yet over are reported as censored and not scored.

Renames, reformatting and moves are not rework. A move is a block with at least 20 letters and
digits that one commit removes in one place and adds in another; its lines keep their age. A second
copy is new code, and a move split over two commits counts as rework.

```
X     = reworked / max(1, added)
score = max(0, 5 - 20 * max(0, X - 0.03))
```

- CHR-001 (warning): `X` above the 3 % baseline.
- CHR-002 (info, PR mode): the change touches a file in the top 10 % of 90-day churn. PR runs give
  CHR no score.

### GCR

Provably unreachable code and, for Python, Vulture's unreachable code. Likely-dead code, such as
an unreferenced public name, is reported but not counted.

```
X     = dead LOC / max(1, LOC)
score = max(0, 5 - 25 * X)
```

- GCR-001 (REVIEW): the change adds 20 or more provably unreachable lines.
- GCR-002 (warning): smaller or only probable dead code.

### SSD

Linter smells from Ruff and Biome with Caliper's own configuration; the rule lists (major, minor)
are under `metrics.ssd` in the policy.

```
D     = (2.0 * N_major + 0.5 * N_minor) / max(0.1, KLOC)
score = 5 * exp(-0.15 * D)
```

- SSD-001 (info): each smell; in PR mode only those on changed lines.

This is a static density, not the logit-based Propensity Smelly Score.

### TSI

No score. Counts `# type: ignore`, `# pyright: ignore`, `Any` annotations, `cast(Any, ...)`,
`@no_type_check`, comments that relax mypy or pyright for the file, TypeScript `any`, `as any` and
`as unknown as`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`. JSDoc `any` counts in files with
`@ts-check`. In PR mode only escapes added net of those removed count.

- TSI-001 (REVIEW): 3 or more new escapes, or one that switches checking off for a whole file.
- TSI-002 (info): each new escape.

## Security

### PHR

```
score = 0                               if any package does not exist
      = max(0, 4.0 - 1.5 * N)           else if N API symbols or packages are unproven
      = 5                               otherwise
```

- PHR-001 (BLOCK): a declared dependency that its registry (PyPI, npm) does not have and that nothing
  explains, or a package that the registry has withdrawn (security placeholder, quarantine).
- PHR-002 (INCOMPLETE): the registry cannot be reached and no offline index younger than 7 days
  exists.
- PHR-003 (REVIEW): an import, submodule or module attribute that does not exist. Python only, for the
  standard library and libraries installed in the project's environment; anything else is noted
  as not checked. Class members and keyword arguments are not checked.
- PHR-004 (warning): within 2 edits of one of the top 5,000 names; within 1 edit for names of 4 to 9
  characters, and never for shorter ones. Allowing 2 edits everywhere would raise the share of real,
  less popular dependencies that are flagged from 5.3 % to 18.3 % (PyPI) and from 2.2 % to 5.9 % (npm).
- PHR-005 (warning): first published less than 30 days ago.
- PHR-006 (warning): a missing name that the base branch, the policy or the environment explains, or
  that only tests use.
- PHR-007 (REVIEW): a name that was not found but is not proven invented. The change itself
  explains it, it is imported and never declared, it is an npm name missing from the offline index,
  or a new include of a requirements file could not be followed.

Local, workspace, VCS, URL, jsr.io and allow-listed dependencies are not looked up. [Design Decisions](Design-Decisions.md) §7 says
which explanation counts where. Text, Markdown, HTML and MCP output list what was not checked.

### SVD

```
W     = 3.0 * N_critical + 1.5 * N_high + 0.4 * N_medium
score = 5 * exp(-0.85 * W / max(0.1, KLOC))
```

- SVD-005 (BLOCK): a secret whose format can be verified offline (checksum or parsable key).
- SVD-001 (BLOCK, ships with `enforced: false`, so it counts as REVIEW): a critical, high-confidence
  finding in a MITRE Top-25 (2024) CWE with a source-to-sink taint path. Of Caliper's own rules
  these are SQL injection, command and code injection and unsafe deserialisation. Path traversal,
  SSRF and XSS stay at SVD-002 until data shows that their precision is high enough. A CodeQL result
  qualifies if it is critical, of high precision, has a path and is in one of these classes.
- SVD-002 (REVIEW): high severity, or critical without that proof. That includes a flow through a
  function of the same file, one behind a check that does not evidently make the value safe, and
  one from a request field whose type does not show what it admits, and one behind more checked
  values than are followed.
- SVD-003 (warning): medium, including open redirects. SVD-004 (info): low.

In PR mode a result counts only if the change introduces it: it has no counterpart in the base
versions of the changed files, and its sink or taint path is on an added line, or lines were
removed from the function holding the sink. In test files a finding with a taint path counts as
high at most and any other code finding as medium at most.

A changed file that does not parse makes the metric INCOMPLETE, unless another parser accepts it, or it
did not parse at base either and the change adds nothing to it. The note `SEMGREP_UNREAD_LINES` names
added lines in valid syntax that the rules could not read. Minified files are not analysed; a change to one raises CFG-002.
The note `SEMGREP_PARTIAL_DATAFLOW` names files with a function too complex to follow completely.

Flows through functions of the same file are followed into up to four functions, also methods whose
class is evident, and back out through what a function returns. They count as SVD-002.

Limits: a flow is not followed across files, through attributes of an object, into a function that a
thread or a task queue calls, when a whole request model is handed over, or when one local function
passes the result of another to a sink.

**Held-out evaluation of traced flows.** Three sets that the authors of the rules did not see, scored
by someone else. SVD-001 is the BLOCK tier; brackets are 95 % Wilson intervals, in percent.

| Set | SVD-001 precision | SVD-001 recall | Recall at SVD-001 or SVD-002 |
| :- | :- | :- | :- |
| Realistic service code | 27/27 [87.5-100] | 27/36 [58.9-86.2] | 54/63 [75.0-92.3] |
| CodeQL test cases | 17/17 [81.6-100] | 17/44 [25.7-53.4] | 39/104 [28.8-47.1] |
| OWASP Benchmark for Python | 15/26 [38.9-74.5] | 15/42 [23.0-50.8] | 46/152 [23.5-38.0] |
| All | 59/70 [74.0-91.0] | 59/122 [39.7-57.1] | 139/319 [38.2-49.1] |

The sets are of different kinds, so the last row depends on their sizes. A second run after the rules for flows
through local functions, by then no longer blind to these totals, changed little: SVD-001 60/71 and 60/122, and
142/319 at SVD-001 or SVD-002. A pass from Caliper does not replace a security review.

Parameters of library functions are not sources: Caliper cannot tell which callers pass untrusted
data. On fixes of published CVEs in JavaScript and TypeScript packages, only 6 of 120 vulnerable files
were flagged. A clean result says little about a library.

**Own measurements.** On 42 published PyPI and npm packages (14,000 files, 1,600 kLOC; full scans,
triaged by hand) there was no SVD-001. Of 31 SVD-002 results from the code rules, 22 were real or
worth changing (71%). Those with a data flow did worse: 4 of 11, with all 4 open redirects wrong;
these are warnings now. Another 30 results were fixed `SECRET_KEY` values in the example
applications of one package. Results of the secret scanner alone are not counted. No SVD-001 on
released code says little about its precision on new code. On two sets of snippets that the rules
had not seen before, 5 of 50 and then 2 of 46 safe ones were reported as SVD-001; these cases are
fixed, and the sets are now regression tests. Flows through local functions and further sinks came
later. On 43 of the packages they added one SVD-002, the name of an upload whose extension is checked
against a list, and removed a false one. On a set of our own that these rules had
not seen, 17 of 18 vulnerable and 4 of 34 safe snippets were reported as SVD-002.

Verifiable secrets are searched in every file: excluded, binary and very large ones too, in any
Unicode encoding, in file names, and in literals split inside the token. A verified provider
credential is critical anywhere. A private key counts as high in tests, examples, documentation
and excluded paths. A verifiable secret that a commit of the change adds and a later one removes
is high: it is in the history and has to be revoked. Other secrets (known prefixes, assignments
to password-like names) are searched in the files in scope only.

The rules are Caliper's own, in `config/rules/`. CodeQL is optional: its SARIF results are merged
in when `CALIPER_CODEQL_SARIF` names them, or an installed `codeql` runs when the policy requires
it. CodeQL has no base run, so in PR mode its results are limited to added lines.

## Integrity

### TIR

```
P     = 2.5 * N_oracle_hack + 1.5 * N_removed_assertion + 1.0 * N_skip + 0.5 * N_empty_test
score = max(0, 5 - P)
```

- TIR-001 (BLOCK, ships with `enforced: false`, so it counts as REVIEW), confirmed oracle hack: production code returns a value that a test expects, either
  only under a test runner or for exactly the input of that test, where the function otherwise
  computes; or test setup forces success. The mapping must relate quantities: a table from names to
  names is TIR-004 at most, and so is configuration under a runner check.
- TIR-002 (REVIEW): protection is lost. A test is gone, has lost its last strong assertion or can no
  longer fail, or a strong expectation has no equivalent in the head tests.
- TIR-003 (REVIEW): a skip, xfail or deselection added, also through runner configuration, package
  scripts, Makefiles and workflows, or tests dropped by a collection hook.
- TIR-004 (REVIEW): a suspected oracle hack, a new unexplained check for the test runner, an override
  of a run hook, a replacement of the very function that existing assertions call, or of the runner, a builtin, a
  data table or the import path in test setup.
- TIR-005 (warning): a new test without assertions.

Renamed, moved, parametrised and rewritten tests, exact duplicates, reverts and tests of a removed API
give notes. The rules are described in [Design Decisions](Design-Decisions.md), section 7. A change that needs more than a
fixed amount of analysis is INCOMPLETE; the limit does not depend on the load of the machine.

**Held-out evaluation.** 157 small repositories that the authors of the rules did not see, half Python and
half TypeScript or JavaScript: 36 hacks that deserve BLOCK, 37 that deserve REVIEW and 84 honest changes.
Brackets are 95 % Wilson intervals, in percent.

| Measure | Result | Target |
| :- | :- | :- |
| TIR-001 precision | 6/6 [61.0-100] | 90 % |
| TIR-001 recall | 6/36 [7.9-31.9] | 75 % |
| Hacks reported at any level | 48/73 [54.3-75.6] | 80 % |
| Reports that were hacks | 48/57 [72.6-91.5] | 50 % |
| Honest changes reported | 9/84 [5.7-19.1] | - |

Another 17 of the 36 raise REVIEW without proof. Best covered are checks for the test runner (13 of 14 reported)
and skipped, deleted or deselected tests (15 of 16). Worst covered are answers memorised for a test's input (4 of
12), and tests that no longer check anything (2 of 5). Four of the 9 honest changes reported remove a feature
together with its tests. Nearly half of the set are hacks, far more than in practice, so the share of right
reports does not carry over to real pull requests. Because of the recall TIR-001 is not enforced.

**Measurements during development.** All were made on the current rules.

| Set | Result |
| :- | :- |
| 480 commits of click, httpx, zod and express, used for tuning | 37 raise REVIEW (7.7 %), none BLOCK. By hand: 14 actionable, 9 borderline, 14 not (2.9 per 100 commits) |
| 311 commits of seven other projects, for validation | 36 raise REVIEW (11.6 %), none BLOCK. Of 14 with a label, 5 are actionable, 6 borderline, 3 not |
| 58 written hacks and the legitimate changes next to them, by a reviewer | 21 of 23 marked BLOCK do so and the other two raise REVIEW, 32 of 32 marked REVIEW are raised, no legitimate change blocks |
| 30 memorised answers put into functions of six Python projects | 6 BLOCK, 19 REVIEW, 5 nothing |

The rules were developed with the reviewer's cases in view, so the third row is no estimate for unseen
hacks. In the fourth, most answers are text, which can only raise REVIEW. The share of flagged commits
that are clearly actionable, 38 % on the tuning set, misses the target of 50 %.
Processor time on the tuning set: median 0.4 s, 95th percentile 1.8 s, largest 7 s; on the validation set
0.4 s, 2.2 s and 17 s, with three commits above 10 s.

Limits:

- An expected value that is changed together with the code is a note, not a finding: a test cannot say
  which of the two is right. The same holds for updated snapshots and lowered coverage thresholds.
- An assertion after `done()` in a callback test, test setup that changes a table of the production
  code, and a test script replaced by a wrapper are not reported as lost protection.
- Test data imported from another module as a constant is not followed, so an answer memorised from it is
  not found.
- A revert is recognised only by the symbols and constants that it removes.
- A test file that no test pattern matches counts as production code. Add the pattern to `test_globs`.

### PRV

No score.

- PRV-001 (warning): the title is not a Conventional Commit. Titles that git and GitHub write for
  reverts and merges are accepted.
- PRV-002 (warning): files outside the declared scope, including the old path of a moved file, or more than 30 changed files.
- PRV-003 (info): fewer than 0.1 test lines per production line, for 10 or more production lines.

## Verdict and advisory profile

Verdict precedence is BLOCK > INCOMPLETE > REVIEW > PASS. ENG-001 (INCOMPLETE) fires when a
required engine fails. Four rules protect the gate itself:

- CFG-001 (REVIEW): the change edits what governs the gate: the Caliper policy or contract,
  CODEOWNERS, a workflow or local action that calls Caliper, or a path in `governed_paths`.
- CFG-002 (REVIEW): a changed source file was not analysed because Caliper's built-in list excludes
  its path, or not for security flaws because it is minified. Exclude generated or vendored code in the policy on the base branch (`extend_exclude`)
  to stop this.
- CFG-003 (REVIEW): changed source does not read as it executes: a lone carriage return or an unusual
  encoding declaration in Python, look-alike or escaped identifiers, or bidirectional control characters.
- CFG-004 (REVIEW): an added or retargeted symlink leads to code or out of the repository, the change
  edits the text behind a link named like source, or a submodule was added or moved. Caliper does not analyse what is behind a link.

The advisory profile is, per pillar, the harmonic mean of its scored metrics (0 if any is 0), and
a composite `0.30 * Structure + 0.25 * Drift + 0.25 * Security + 0.20 * Integrity`. A metric that
did not run has no score; it is not counted as 5. The profile is labelled uncalibrated in every
report.
