# Operations

## Engines

`install-engines` downloads the pinned Biome and PMD builds and verifies their SHA-256
(`--check`, `--list`, `--only biome`). The other engines come with the Python package, except the
optional ones: PMD needs Java; CodeQL is not installed by Caliper (set `CALIPER_CODEQL_SARIF` to
SARIF files from an earlier step, or make `engines.codeql.required` true with `codeql` on `PATH`).

Engines and offline data live in `$CALIPER_ENGINE_DIR`, else `engine/` of a source checkout, else
`~/.cache/caliper/engine`. Cache that directory in CI, keyed on the Caliper version.

`caliper doctor` shows every engine and the offline data. It exits 3 when a required engine cannot
run.

## Network and offline use

Only package checks and `registry refresh` use the network (PyPI and npm). `install-engines`
downloads from the npm registry and GitHub.

```bash
caliper registry refresh      # write offline name filters for PyPI and npm
caliper registry status       # their age
caliper gate --offline        # no live lookups
```

- A filter is usable for 7 days (`registry.ttl_days`). Refresh it daily
  (`.github/workflows/registry-refresh.yml` shows one way; a consumer must restore the files into
  its engine directory).
- Offline, a PyPI name missing from a fresh filter is reported as not existing (PHR-001). A package
  published after the snapshot can therefore block: refresh before investigating. The filter has
  a false-positive rate of one in a million, which lets an invented name pass.
- npm publishes no complete list of its packages. The npm filter joins two community lists and still
  misses real packages, so a name it does not hold needs review (PHR-007) and does not block.
- Without a usable filter or a registry, a new dependency is INCOMPLETE (PHR-002).
- Private packages: list them under `registry.private_packages` in the policy on the base branch.
  They are never sent to a public registry. Neither are names of projects whose package index, set on
  the base branch or in the environment, replaces the public one (`index-url`, `registry=`).
- Every other new dependency name is sent, including one that a new index of the change would serve and
  one in the repository's own npm scope. Only the name (or npm scope) is sent, nothing else.

## Time budgets

Each engine has a timeout in the policy (`engines.<name>.timeout_s`). A timeout is an engine
failure, never an empty result.

| Run | Target (95th percentile) | Measured |
| :- | :- | :- |
| Check by a coding agent (MCP) | 3 s | 0.6 to 1.9 s |
| `caliper gate` | 30 s | 5.3 to 8.2 s |
| `caliper scan` | 5 min | 19 s |

Measured on an idle machine and one Python repository of 101,000 lines.

The `integrity` engine counts its own computing time, so a busy machine does not fail it. A fail-closed engine that runs inside
Caliper may take up to three times its `timeout_s` on the clock. On repositories of about 14,000 source files a gate can take
two minutes, and the advisory clone and import checks may time out.

## INCOMPLETE

The report lists each cause under `incomplete` with the engine and the reason.

| Cause | Default | Exit code |
| :- | :- | :- |
| Security engine (`semgrep`, `secrets`, `registry`, `integrity`) | fail closed | 3 |
| Any engine that feeds a BLOCK rule, such as `import_graph` with a `severity: block` contract | fail closed | 3 |
| File in the change that no parser accepts (`PARSE_ERROR`) | fail closed | 3, or 0 once approved |
| Untouched file that does not parse | fail open | unchanged |
| Advisory engine (the others) | fail open | unchanged |

To resolve it: run `caliper doctor`; run `install-engines`; check registry access or refresh the
filters; raise the engine's timeout.

A `PARSE_ERROR` names file and line. Fix the syntax. Where a second parser accepts the file, the
cause is advisory and nothing needs doing. If the file is valid and still fails the gate, a person can
read it and approve the change: the approval clears this cause when it is the only security cause,
and the report records it. No approval clears a failed engine
or a file above `limits.max_file_bytes`.

The policy keys `enforcement.incomplete_security` and
`incomplete_advisory` change the defaults. Do not set security causes to fail open to get a merge
through.

## Shadow rollout

1. `caliper init --package-spec SPEC`, then commit the policy, contract and workflow in their own
   pull request. `SPEC` is a pinned source of Caliper: `name==version`, `git+https://...@<commit>`
   or a wheel URL with `#sha256=`. Without the option the workflow reads the repository variable
   `CALIPER_PACKAGE_SPEC`, which GitHub does not pass to pull requests from forks: their gate
   fails. Add CODEOWNERS entries for `.github/` and both Caliper files.
2. The workflow runs `caliper gate --shadow`: it comments and uploads reports and fails nothing.
3. Collect telemetry. A run enters the shadow log when it is `--shadow`, has `--pr` or `--event`,
   judges a committed head and is not limited by `--metrics`. Locally the log is `.git/caliper/shadow.jsonl`; in CI the workflow
   uploads it as an artifact, merged with `caliper shadow import`.
4. Label what reviewers decided:

   ```bash
   caliper shadow label 42 SVD-001 agree --fingerprint <fingerprint>
   caliper shadow label 42 SVD-001 false_alert --fingerprint <fingerprint>
   caliper shadow label 43 SC-001 missed --path src/orders.py
   ```

   Records carry the repository name, so the logs of several repositories can be merged. Outside a
   checkout, name it with `--repository`.
5. `caliper shadow report` compares the labels with the targets.
6. Enforce: do the checks below, remove `--shadow` and make the job a required check. Keep a rule
   that has not earned it out of the way with `rules: {ARCH-001: {band: BLOCK, enforced: false}}`,
   which counts it as REVIEW. SVD-001 and TIR-001 ship that way.

### Enforcing SVD-001 and TIR-001

SVD-001 reports traced injection flows. It is a BLOCK rule that ships with `enforced: false`: reports
list it as "would block, not enforced", `verdict` is BLOCK, `effective_verdict` is REVIEW and the exit
code is 4. A sign-off (`--approved`) clears it. Verified secrets are SVD-005, which is enforced.

Its precision on code it had not seen was 84 %, below the 90 % that a BLOCK needs, and it differs a
lot between kinds of code ([Metrics Reference](Metrics-Reference.md)). Your code decides:

1. Label every SVD-001 alert `agree` or `false_alert`, and what it overlooked `missed`.
2. Wait until `caliper shadow report` lists SVD-001 under "meet the targets and may be enforced".
3. On the base branch, set this in `caliper.policy.yaml`:

   ```yaml
   rules:
     SVD-001: {enforced: true}
   ```

4. Keep labelling. Set it back when the report says "miss the targets, do not enforce".

TIR-001, confirmed test hacks, ships the same way and is enforced the same way. All 6 alerts on unseen
hacks were right, but it proved only 6 of the 36 that deserve a BLOCK, against a target of 75 %.

The log holds the repository name, rule ids, fingerprints and paths, no source text or messages.

### Before enforcing

The generated workflow could not be tested on GitHub itself. Verify in a trial repository:

- **Both triggers.** The workflow runs on `pull_request` and on `pull_request_review`, so one commit
  can have two `gate` check runs. Open a change that needs review (the check fails), approve it, and
  confirm that the older failed run does not keep the merge blocked. If it does, re-run the failed
  job after the approval.
- **A pull request from a fork.** The gate installs Caliper and fails or passes on its merits; the
  comment is missing because the token is read-only.
- **A retargeted pull request.** Approve, then change the base branch: the approval must no longer
  count. This reads the events of the pull request; if they cannot be read, no approval counts.
- **Who can disable the gate.** `pull_request` runs the workflow of the pull request itself, so
  CFG-001 cannot report a change that removes the call. Require code owner review for `.github/`, or
  enforce the workflow with an organization ruleset. Files outside `.github/workflows/` and
  `.github/actions/` that call Caliper, such as a script, belong in `governed_paths`.

## Calibration

| Tier | Precision | Recall | False-alert PRs per 100 |
| :- | :- | :- | :- |
| BLOCK | at least 90 % (PHR-001: 99 %) | at least 75 % | at most 0.5 |
| REVIEW | at least 50 % | at least 80 % | at most 5 |

`shadow report` answers `insufficient_data` until there is enough to tell: at least 30 PRs with
labelled alerts (100 for PHR-001) and, for the alert budget, 200 PRs for BLOCK rules and 20 for
REVIEW. The command recommends; it never edits the policy. A Caliper release has a stricter bar
([Versioning Standard](Versioning-Standard.md)).

- **One PR, one sample.** Alerts on one PR are not independent, so a PR counts once per rule. With
  mixed labels it contributes the share of alerts that were right. Precision and recall are printed
  with 95 % intervals; with 30 samples these are wide.
- **Recall.** It is measured only if misses were labelled. A BLOCK rule does not pass without it:
  label misses, or measure on a corpus with `--benchmark`.
- **False-alert PRs.** A PR counts when an alert on it was labelled false and none was labelled
  agree. Unlabelled alerts do not hide it.
- **Which runs count.** The last run of each PR, plus labelled alerts of its earlier runs under the
  same policy and version, so that fixing a confirmed finding does not erase it. Only the most
  recent policy of each repository is judged, else tuning would not show. `--policy-digest DIGEST`
  or `all` selects others. A mix of policies or versions is announced.

- `--benchmark cases.jsonl` judges a labelled corpus instead. One case per line:
  `{"case": "id", "expected": ["PHR-001"], "actual": []}`.
- `--outcomes outcomes.csv` correlates metric scores with numbers recorded per commit (a `commit`
  column, one column per outcome).

## History

`gate` and `scan` record committed runs in `.git/caliper/history.db` (`--no-record` to skip; runs
limited by `--metrics` are skipped too).
`caliper dashboard` writes an HTML page from it. Trends use scans, since a PR run scores only its
diff. Recording failures never change a result.

## JSON report

The JSON report (schema `1.1`, `caliper schema`) carries:

| Field | Content |
| :- | :- |
| `verdict` | Full precedence result |
| `enforcement` | `effective_verdict`, `exit_code`, `mode`, `approved`, `unenforced_rules` |
| `triggers` | Rules that fired, with `rule_id`, `code`, `band`, `count`, `fingerprints` |
| `findings` | `fingerprint`, `rule_id`, `path`, `start_line`, `message`, `evidence`, `remediation` |
| `incomplete` | Engines that did not run, and why |
| `notes` | What was not covered |

A fingerprint identifies a finding across runs. Exact versioning guarantees are in
the [Versioning Standard](Versioning-Standard.md).
