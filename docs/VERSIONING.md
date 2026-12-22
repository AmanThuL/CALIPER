# Versioning standard

Normative for every Caliper release. MUST, MUST NOT and MAY are used in the RFC 2119 sense.
`build_tools/release.py check` enforces what can be checked by a machine (last section).

## 1. Version axes

Each contract has its own version. They move independently, within the limits in section 4.

| Axis | Form | Source of truth | Current |
| :- | :- | :- | :- |
| Product | SemVer 2.0 meaning, PEP 440 spelling | `caliper/_version.py` | `1.0.0b1` |
| Report schema | `MAJOR.MINOR` | `SCHEMA_VERSION`, `docs/SCHEMA_CHANGELOG.md` | `1.1` |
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
default policy into BLOCK, REVIEW or INCOMPLETE.

The public contract is:

- default rule bands, enforcement and thresholds, the set of required engines, and fail-open or
  fail-closed behaviour;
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
| Engine newly required; default changed from fail-open to fail-closed or shadow to enforce | MAJOR |
| BLOCK rule demoted to `warning` or `info` (protection removed) | MAJOR |
| Dropping a Python version that is still supported upstream | MAJOR |
| **New rule**, which MUST arrive as `warning` or `info` | MINOR |
| BLOCK rule set to `enforced: false`, or REVIEW rule lowered, because of false positives | MINOR |
| Gating threshold loosened; any threshold of a non-gating rule | MINOR |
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

Why this strictness: a gate that starts failing builds after a routine upgrade gets switched off.
`~=1.2` must never add a way to fail a merge except by finding what the rules already promised.

## 5. Rule IDs and fingerprints

- A rule ID is never reused or renumbered and its code is never renamed. A retired ID stays in
  `build_tools/snapshots/contracts.json` under `retired_rules`.
- A fingerprint identifies a finding across runs. Shadow labels and dashboards join on it, so
  changing how it is computed is a MAJOR change.

## 6. The other axes

- **Report schema.** MINOR adds optional fields or enum values; MAJOR removes, renames or retypes.
  A schema MAJOR requires a product MAJOR; a schema MINOR requires at least a product MINOR.
  Every change gets a `docs/SCHEMA_CHANGELOG.md` entry. A released schema version is frozen.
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
  but declares only minimum versions of the other Python packages, so each release attaches
  `caliper-constraints-<version>.txt` with the exact tested pins. Reproducible gating MUST install with it. Every report records the engine
  versions that ran, and `caliper version` lists the other axes of an installation.

## 7. Stages and their entry criteria

Stages only move forward: alpha, beta, rc, final. A stage is optional except rc before a release
that newly enforces a BLOCK rule.

| Stage | Entry criteria | What may still change |
| :- | :- | :- |
| alpha | Builds; tests pass | Anything |
| beta | Every in-scope feature of `docs/DESIGN.md` section 1 is implemented; CI is green on all supported Pythons; golden fixtures pass; known limits are documented | Anything, listed in the changelog. Run in shadow mode |
| rc | Calibration targets below are met and recorded in `docs/calibration/X.Y.Z.md`; no open false-BLOCK defect; interfaces in section 3 frozen | Fixes only |
| final | At least 14 days of pilot use of the last rc with no new false BLOCK; no interface change since that rc; each enforced BLOCK rule approved by name in the calibration report | - |

### 1.0.0 is conditional on calibration

The SDD makes general availability depend on shadow-mode calibration against its section 8.1
targets. That calibration needs real pull requests from real teams and has not happened, so the
current version is a beta, `1.0.0b1`. Its thresholds and scoring coefficients are uncalibrated.

`1.0.0rc1` is unlocked by a committed calibration report that shows:

| Rules | Precision | Recall | Alert budget |
| :- | :- | :- | :- |
| BLOCK (PHR-001, SVD-001, TIR-001, ARCH-001) | >= 90 %, PHR-001 >= 99 % | >= 75 % of the high-confidence subset | <= 0.5 false blocks per 100 PRs |
| REVIEW | >= 50 % judged actionable | >= 80 % | <= 5 unactionable escalations per 100 PRs |

- The false-block budget is measured on at least 600 shadow-evaluated pull requests with every
  BLOCK labelled. With no false block in 600, the 95 % upper bound is 0.5 per 100; fewer pull
  requests cannot show the target is met.
- BLOCK recall comes from labelled corpora (package-hallucination datasets, BaxBench, CASTLE,
  Reward Hacking Benchmark), because defects of this kind are too rare in live traffic.
- A rule that misses its BLOCK target ships with `enforced: false`; a REVIEW rule that misses its
  target ships as `warning`. Neither holds back the release.

`1.0.0` is unlocked by the final-stage criteria above.

## 8. Branches, support and hotfixes

- `main` carries the next release. Every change arrives through a pull request.
- `release/X.Y` is created from tag `vX.Y.0` when `X.Y` needs a fix after `main` has moved on.
- Hotfix: fix on `main` first, cherry-pick to `release/X.Y`, `release.py bump patch` there, tag
  there, then copy the changelog section back to `main`. Release tags MUST be on `main` or a
  `release/X.Y` branch.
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
  must stop, or damages data. Publish the fix first; then mark the changelog heading `[YANKED]`
  with the reason, edit the GitHub Release title to start with `[YANKED]`, and yank the file on
  PyPI if published. The tag stays.

## 11. Making a release

```bash
uv run python build_tools/release.py next              # suggestion from Conventional Commits
uv run python build_tools/release.py bump current      # first release of the version already set
uv run python build_tools/release.py bump beta         # or: patch, minor, major, rc, final
uv run python build_tools/release.py bump minor --pre beta   # open a pre-release
uv run python build_tools/release.py check --tag vX.Y.Z
```

`bump` edits `_version.py`, the README status line and `CHANGELOG.md` (`--dry-run` shows the diff)
and prints the commit, tag and push commands. It never runs them. Pushing the tag starts
`.github/workflows/release.yml`.

`next` reads commit headers: `!` or a `BREAKING CHANGE:` footer is major, `feat` is minor, `fix`,
`perf` and `revert` are patch. A commit that changes detection without being a feature adds the
footer `Gate-Behaviour: <what>`, which makes it at least minor. The suggestion is advice; section 4
decides.

## 12. What the tooling enforces

`release.py check` runs in CI and before every release:

- one product version (`_version.py`, README, build configuration) in canonical spelling that
  never goes backwards, and a tag that matches it;
- a changelog section for the version (or, before release, entries under Unreleased);
- `build_tools/snapshots/` equal to the report schema and to the rule, engine, exit-code,
  fingerprint, command-line and MCP-tool contracts in the code (`release.py snapshot` records an
  intended change, so it appears in review);
- compared with the last release tag: no report-schema change without a schema version bump and a
  changelog entry, no renamed or reused rule ID;
- compared with the last final release: no gate-tightening default, removed field, command, flag
  or MCP parameter, changed flag default or changed fingerprint without a new MAJOR number;
- a calibration report before an rc or final that newly enforces a BLOCK rule.

It cannot judge detection fixes, engine behaviour, what a command or tool returns, or whether a
calibration report's numbers are right. Reviewers check those, using the pull request template.
