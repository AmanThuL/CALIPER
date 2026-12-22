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
- Offline, a name missing from a fresh filter is reported as not existing (PHR-001). A package
  published after the snapshot can therefore block: refresh before investigating. The filter has
  a false-positive rate of one in a million, which lets an invented name pass.
- Without a usable filter or a registry, a new dependency is INCOMPLETE (PHR-002).
- Private packages: list them under `registry.private_packages` in the policy on the base branch.
  They are never sent to a public registry.

## Time budgets

Each engine has a timeout in the policy (`engines.<name>.timeout_s`). A timeout is an engine
failure, never an empty result.

The design targets (95th percentile) are under 3 s for an MCP diff run, 30 s for a CI gate and
5 minutes for a full scan. They have not been measured on real repositories.

## INCOMPLETE

The report lists each cause under `incomplete` with the engine and the reason.

| Cause | Default | Exit code |
| :- | :- | :- |
| Security engine (`semgrep`, `secrets`, `registry`, `integrity`) | fail closed | 3 |
| Advisory engine (the others) | fail open | unchanged |

To resolve it: run `caliper doctor`; run `install-engines`; check registry access or refresh the
filters; raise the engine's timeout. The policy keys `enforcement.incomplete_security` and
`incomplete_advisory` change the defaults. Do not set security causes to fail open to get a merge
through.

## Shadow rollout

1. `caliper init`, then commit the policy, contract and workflow in their own pull request. Add
   CODEOWNERS entries for all three, and set the repository variable `CALIPER_PACKAGE_SPEC` to a
   pinned source of Caliper.
2. The workflow runs `caliper gate --shadow`: it comments and uploads reports and fails nothing.
3. Collect telemetry. A run enters the shadow log when it is `--shadow`, has `--pr` or `--event`,
   and judges a committed head. Locally the log is `.git/caliper/shadow.jsonl`; in CI the workflow
   uploads it as an artifact, merged with `caliper shadow import`.
4. Label what reviewers decided:

   ```bash
   caliper shadow label 42 SVD-001 agree --fingerprint <fingerprint>
   caliper shadow label 42 SVD-001 false_alert --fingerprint <fingerprint>
   caliper shadow label 43 SC-001 missed --path src/orders.py
   ```

5. `caliper shadow report` compares the labels with the targets.
6. Enforce: remove `--shadow` and make the job a required check. Keep a rule that has not earned
   it out of the way with `rules: {SVD-001: {band: BLOCK, enforced: false}}`, which counts it as
   REVIEW.

The log holds rule ids, fingerprints and paths, no source text or messages.

## Calibration

| Tier | Precision | Recall | False-alert PRs per 100 |
| :- | :- | :- | :- |
| BLOCK | at least 90 % (PHR-001: 99 %) | at least 75 % | at most 0.5 |
| REVIEW | at least 50 % | at least 80 % | at most 5 |

`shadow report` answers `insufficient_data` until there is enough to tell: at least 30 labelled
alerts (100 for PHR-001) and, for the alert budget, 200 PRs for BLOCK rules and 20 for REVIEW.
Recall is stated only if misses were labelled. The command recommends; it never edits the policy.
A Caliper release has a stricter bar (`docs/VERSIONING.md`).

- `--benchmark cases.jsonl` judges a labelled corpus instead. One case per line:
  `{"case": "id", "expected": ["PHR-001"], "actual": []}`.
- `--outcomes outcomes.csv` correlates metric scores with numbers recorded per commit (a `commit`
  column, one column per outcome).

## History

`gate` and `scan` record committed runs in `.git/caliper/history.db` (`--no-record` to skip).
`caliper dashboard` writes an HTML page from it. Trends use scans, since a PR run scores only its
diff. Recording failures never change a result.
