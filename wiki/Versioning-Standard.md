# Versioning standard

Normative for every Caliper release. MUST, MUST NOT and MAY are used in the RFC 2119 sense.
`build_tools/release.py check` enforces what can be checked by a machine (last section).

## 1. Version axes

Each contract has its own version. They move independently, within the limits in section 4.

| Axis | Form | Source of truth | Current |
| :- | :- | :- | :- |
| Product | SemVer 2.0 meaning, PEP 440 spelling | `caliper/_version.py` | `1.0.0b1` |
| Report schema | `MAJOR.MINOR` | `SCHEMA_VERSION`, [`docs/SCHEMA_CHANGELOG.md`](../docs/SCHEMA_CHANGELOG.md) | `1.1` |
| Policy file, architecture contract, `languages.yaml` | integer `version:` | the file; shipped default in `config/` | `1` |
| MCP tool contract | the product version | `caliper/mcp/server.py` | product |
| Tracking database | integer | `caliper/history/db.py` | with the file |
| Registry index (Bloom filters) | integer in the file header | `caliper/registry/bloom.py` | with the file |
| Engine lock | exact pins | `uv.lock`, `engine/engines.lock.json`; `constraints` file of each release | with the release |

## 2. Product version spelling

The package uses PEP 440. Git tags, the changelog and GitHub Releases use SemVer. The mapping is
one to one, and no other forms (`.post`, `.dev`, local segments, epochs) are released.

| Package (PEP 440) | Tag (SemVer) | Stage |
| :- | :- | :- |
| `X.Y.ZaN` | `vX.Y.Z-alpha.N` | alpha |
| `X.Y.ZbN` | `vX.Y.Z-beta.N` | beta |
| `X.Y.ZrcN` | `vX.Y.Z-rc.N` | release candidate |
| `X.Y.Z` | `vX.Y.Z` | final |

`N` starts at 1. Example: `1.0.0b1` is tagged `v1.0.0-beta.1`.

## 3. What breaking means for a gate

The primary contract of a gate is its decision. A change is **gate-tightening** when, for the same
repository, change, policy file and registry answers, it can turn a result that exited 0 under the
default policy into BLOCK, REVIEW or INCOMPLETE. A change is **protection-removing** when it can
turn a BLOCK, or an INCOMPLETE that failed closed, into a result that exits 0. Both are breaking:
the first fails builds that did nothing wrong, the second passes what the gate promised to stop
and looks like success.

The public contract is:

- the whole default policy (`config/policy.yaml`) as far as it can change a verdict: rule bands,
  enforcement and thresholds, required engines and their time limits, fail-open or fail-closed
  behaviour, excluded paths, which metrics read test files; and the same for `languages.yaml`;
- exit codes, command names, flags and their defaults;
- rule IDs, their codes, and finding fingerprints;
- the report schema, the policy and architecture-contract formats, the MCP tools.

Message text, remediation text, note codes, timings, HTML layout and advisory scores are not part
of it.

## 4. Choosing the number

| Change | Release |
| :- | :- |
| Exit code, CLI command or flag removed, renamed or given a new meaning or default | MAJOR |
| Report schema field removed, renamed or retyped; a new verdict value | MAJOR, and schema MAJOR |
| Rule ID retired; finding fingerprint algorithm or a rule's evidence keys changed | MAJOR |
| Rule raised to REVIEW or BLOCK; BLOCK rule changed from `enforced: false` to `true` | MAJOR |
| Gating threshold tightened (REVIEW or BLOCK rules, including God Module limits) | MAJOR |
| Engine newly required or given less time; default changed from fail-open to fail-closed or shadow to enforce | MAJOR |
| Default exclude list changed; a metric with gating rules newly reads test files; a language newly analysed | MAJOR |
| Protection removed: BLOCK rule demoted to `warning` or `info`; security engine no longer required, or made `advisory`; security causes changed to fail-open; default mode changed to shadow; test files no longer read by a metric with a BLOCK rule; a language or file extension no longer analysed | MAJOR |
| Policy or contract key, or a value it accepts, removed | MAJOR, and a higher `version:` of that file |
| Engine removed from the policy (policies that name it are rejected) | MAJOR |
| Dropping a Python version that is still supported upstream (declared, see below) | MAJOR |
| **New rule**, which MUST arrive as `warning` or `info` | MINOR |
| BLOCK rule set to `enforced: false`, or REVIEW rule lowered, because of false positives | MINOR |
| Advisory engine no longer required | MINOR |
| Gating threshold loosened; any threshold of a non-gating rule | MINOR |
| Any other default of the policy or of `languages.yaml` | declared, see below |
| Detection fix: an existing rule now finds what its documented trigger already covers | MINOR |
| Scoring formula or coefficient changed (scores are advisory) | MINOR |
| Engine pin changed | MINOR; MAJOR if it makes a rule gate on a new class of code |
| New command, flag, optional policy key, MCP tool or optional parameter, schema field | MINOR |
| Dropping a Python version after its upstream end of life | MINOR |
| False-positive fix, crash fix, performance, documentation | PATCH |
| Formula implementation corrected to match its documented definition | PATCH |

Rules that follow from the table:

1. A PATCH release MUST NOT be gate-tightening on purpose. The exception is a crash fix: a run that
   used to fail open may now complete and report findings.
2. A new rule cannot start gating until the next MAJOR. `enforced: false` is not a way in: it
   still yields REVIEW. Teams that want the rule earlier raise its band in their own policy.
3. A release that contains a detection fix or an engine change lists it under `### Gate behaviour`
   in the changelog.
4. Scores from releases with different scoring formulas are not comparable; the changelog MUST say
   so.

**Declared changes.** Some defaults have no fixed level: whether `registry.ttl_days` or a test glob
can fail a merge depends on the change. `release.py check` fails on every changed or new default
that it has no rule for and prints the entry to add under `### Gate behaviour` in the changelog:

```
- [minor] `policy.registry.ttl_days` 7 -> 10: filters of up to ten days are accepted offline.
```

The level is `[major]` if the change can fail a merge that used to pass or removes protection, else
`[minor]`, or `[patch]` for a false-positive fix. The values are relative to the last final release,
so changing the default again needs a new entry. A new policy key therefore cannot slip in unseen.

Why this strictness: a gate that starts failing builds after a routine upgrade gets switched off.
`~=1.2` must never add a way to fail a merge except by finding what the rules already promised.

## 5. Rule IDs and fingerprints

- A rule ID is never reused or renumbered and its code is never renamed. A retired ID stays in
  `build_tools/snapshots/contracts.json` under `retired_rules` for good. A rule leaves only
  through `release.py snapshot --retire ID`, which is a MAJOR change whatever its band.
- A fingerprint identifies a finding across runs. Shadow labels and dashboards join on it, so
  changing how it is computed is a MAJOR change.

## 6. The other axes

- **Report schema.** MINOR adds optional fields or enum values; MAJOR removes, renames or retypes.
  A schema MAJOR requires a product MAJOR; a schema MINOR requires at least a product MINOR.
  Every change gets a [`docs/SCHEMA_CHANGELOG.md`](../docs/SCHEMA_CHANGELOG.md) entry. A released schema version is frozen.
  The published JSON Schema rejects unknown fields, so consumers MUST read `schema_version` and
  validate with the matching schema, or ignore fields they do not know.
- **Policy and contract `version:`.** Increases only when a previously valid file would be
  rejected or mean something else, which also requires a product MAJOR. New optional keys do not
  increase it (an older Caliper rejects them as unknown).
- **MCP tools.** Removing or renaming a tool or parameter, or making a parameter required, is
  MAJOR. Adding a tool or an optional parameter is MINOR.
- **Tracking database.** A schema change increases the integer and ships a forward migration that
  keeps all runs and labels. Caliper MUST refuse a database newer than it understands. Migrations
  may ship in MINOR releases; downgrading needs a backup.
- **Registry index.** A format change increases the header integer. An index of an unknown format
  is treated as absent (which yields INCOMPLETE when the registry is unreachable), never as
  "package exists". Indexes are rebuilt, not migrated.
- **Engine lock.** `uv.lock` (Python packages) and `engine/engines.lock.json` (downloaded
  binaries, with SHA-256) are what CI tests. The wheel carries the second and pins Semgrep exactly,
  but declares only minimum versions of the other Python packages. CI also runs the tests with
  exactly those minimums. Each release attaches `caliper-constraints-<version>.txt` with the pins
  of `uv.lock`; reproducible gating MUST install with it. The wheel itself is built with the
  hash-pinned backend of `build_tools/build-constraints.txt`. Every report records the engine
  versions that ran, and `caliper version` lists the other axes of an installation.

## 7. Stages and their entry criteria

Stages only move forward: alpha, beta, rc, final. A stage is optional except rc before a release
that newly enforces a BLOCK rule; for such a release `release.py` refuses a final without an rc.
A PATCH release needs no stages: its entry criterion is that CI and `release.py check` pass.

| Stage | Entry criteria | What may still change |
| :- | :- | :- |
| alpha | Builds; tests pass | Anything |
| beta | Every in-scope feature of [Design Decisions](Design-Decisions.md) section 1 is implemented; CI is green on all supported Pythons; golden fixtures pass; known limits are documented | Anything, listed in the changelog. Run in shadow mode |
| rc | Calibration targets below are met and recorded in `docs/calibration/X.Y.Z.md`; no open false-BLOCK defect; interfaces in section 3 frozen | Fixes only |
| final | At least 14 days of pilot use of the last rc with no new false BLOCK; no interface change since that rc; each enforced BLOCK rule approved by name in the calibration report | - |

### 1.0.0 is conditional on calibration

The SDD makes general availability depend on shadow-mode calibration against its section 8.1
targets. That calibration needs real pull requests from real teams and has not happened, so the
current version is a beta, `1.0.0b1`. Its thresholds and scoring coefficients are uncalibrated.

`1.0.0rc1` is unlocked by a committed calibration report that shows:

| Rules | Precision | Recall | Alert budget |
| :- | :- | :- | :- |
| BLOCK (PHR-001, SVD-001, SVD-005, TIR-001, ARCH-001) | >= 90 %, PHR-001 >= 99 % | >= 75 % of the high-confidence subset | <= 0.5 false blocks per 100 PRs |
| REVIEW | >= 50 % judged actionable | >= 80 % | <= 5 unactionable escalations per 100 PRs |

- The false-block budget is measured on at least 600 shadow-evaluated pull requests with every
  BLOCK labelled. With no false block in 600, the 95 % upper bound is 0.5 per 100; fewer pull
  requests cannot show the target is met.
- BLOCK recall comes from labelled corpora (package-hallucination datasets, BaxBench, CASTLE,
  Reward Hacking Benchmark), because defects of this kind are too rare in live traffic.
- A rule that misses its BLOCK target ships with `enforced: false`; a REVIEW rule that misses its
  target ships as `warning`. Neither holds back the release. SVD-001 and TIR-001 ship unenforced for
  this reason.

`1.0.0` is unlocked by the final-stage criteria above.

## 8. Branches, support and hotfixes

- `main` carries the next release. A change reaches it by a pull request or by a maintainer's
  direct push. Either way CI runs on the commit, and CI and `release.py check` MUST pass on a commit
  before it is tagged. A red `main` is repaired before anything else is added.
- Release tags MUST be on `main` or on the `release/X.Y` branch of their own `X.Y`.
- `release/X.Y` is created from tag `vX.Y.0` when `X.Y` needs a fix after `main` has moved on. From
  then on patches of `X.Y` come only from that branch; `main` continues with the next MINOR.
- Hotfix:
  1. Fix it on `main`.
  2. `git cherry-pick` the fix onto `release/X.Y`. If `CHANGELOG.md` conflicts, keep the branch's
     file and add the entry of the fix under Unreleased.
  3. On the branch: `release.py bump patch`, commit, push, wait for CI, tag.
  4. Copy the new changelog section to `main`, above the section of the release it fixes, and take
     the entry out of Unreleased there. `check` on `main` warns until this is done and `bump`
     refuses to prepare the next release.
- Supported: the newest minor of the newest major. The previous major receives fixes for security
  defects and false BLOCKs for six months after the new major. Among pre-releases only the newest
  is supported.

## 9. Deprecation

Anything in section 3 is removed only in a MAJOR release, after at least one MINOR release and 90
days in which it still works, prints a warning on use, and is listed under `### Deprecated`. A
security defect may shorten the period; the changelog says why.

## 10. Tags, releases and yanking

- Release tags are annotated, immutable and never moved, deleted or reused. A wrong release is
  fixed by a new version.
- A release is yanked when it can produce a false BLOCK at scale, passes something its BLOCK rules
  must stop, or damages data. Publish the fix first; then end the changelog heading with
  `[YANKED]` and give the reason in the first line below it, edit the GitHub Release title to start
  with `[YANKED]`, and yank the file on PyPI if published. The tag stays.

## 11. Making a release

```bash
uv run python build_tools/release.py next              # suggestion from Conventional Commits
uv run python build_tools/release.py bump current      # first release of the version already set
uv run python build_tools/release.py bump beta         # or: patch, minor, major, rc, final
uv run python build_tools/release.py bump minor --pre beta   # open a pre-release
uv run python build_tools/release.py check --tag vX.Y.Z
```

`bump` edits `_version.py`, the README status line and `CHANGELOG.md` (`--dry-run` shows the diff)
and prints the commit, tag and push commands. It never runs them.

1. `bump`, then commit.
2. Push the commit to `main` (or `release/X.Y`), or merge it through a pull request.
3. Wait until CI has passed for the commit that is now on that branch, and run
   `release.py check --tag vX.Y.Z` on it.
4. Tag that commit and push the tag.

Pushing the tag starts `.github/workflows/release.yml`. It trusts no earlier run: it repeats every
CI job and `check --tag` on the tagged commit before it builds, attests and publishes.

`next` reads commit headers: `!` or a `BREAKING CHANGE:` footer is major, `feat` is minor, `fix`,
`perf` and `revert` are patch. A commit that changes detection without being a feature adds the
footer `Gate-Behaviour: <what>`, which makes it at least minor. The suggestion is advice; section 4
decides.

## 12. What the tooling enforces

`release.py check` runs in CI and before every release:

- one product version (`_version.py`, README, build configuration) in canonical spelling that
  never goes backwards, and a tag that matches it;
- a changelog section for the version (or, before release, entries under Unreleased);
- `build_tools/snapshots/` equal to the contracts in the code: the report schema, rules, the whole
  default policy and language profiles, file formats, engine versions, exit codes, fingerprints,
  the options of every installed command under every spelling, and the MCP tools. `release.py
  snapshot` records an intended change, so it appears in the diff;
- compared with the last release tag: no report-schema change without a schema version bump and a
  changelog entry; no rule ID renamed, reused, dropped without retirement or removed from
  `retired_rules`;
- compared with the last final release: a number that fits section 4. Every change above is sorted
  into MAJOR, MINOR or undeclared; a MAJOR change in a MINOR or PATCH, a MINOR change in a PATCH
  and any undeclared change is an error. The rules are in `build_tools/release_classify.py`;
- a calibration report before an rc or final that newly enforces a BLOCK rule, and an rc before
  that final.

It cannot judge detection fixes, the built-in rule files and word lists, engine behaviour, what a
command or tool returns, whether a declared level is right, or whether a calibration report's
numbers are. Whoever brings the change to `main` checks those, using the list in the pull request
template.
