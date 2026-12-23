# Caliper

Caliper is a deterministic quality gate for pull requests written by AI agents. It reads two git
trees, judges what the change introduces, and returns a verdict with the file, line and evidence
for each finding. It never imports or runs the analysed code, and no model takes part in a verdict.

Current version: `1.0.0b1`

**This is a beta.** No rule or threshold has been calibrated on real pull requests. Run it in
shadow mode until you have measured it on your own repository ([Rolling Out](wiki/Rolling-Out.md)).

It checks, for Python and TypeScript/JavaScript:

- invented packages and, for Python, APIs that do not exist
- verifiable secrets, which block, and injection flows, which ask for review
- tampered tests: forced oracles, removed or weakened assertions, added skips
- new import cycles and violations of declared layers
- clones, high cognitive complexity, God Modules, dead code, type escape hatches

[What It Checks](wiki/What-It-Checks.md) lists every rule.

## Install

Requires Python 3.12 or later, git and [uv](https://docs.astral.sh/uv/). The package is not
published to PyPI yet, so install from a checkout of this repository:

```bash
uv tool install --constraints <(uv export --frozen --no-dev --no-emit-project --no-hashes) .
install-engines     # pinned Biome and PMD, checksum verified; PMD needs Java
caliper doctor      # every required engine must be "ok"
```

For development, use `uv sync` and `uv run caliper` instead (`CONTRIBUTING.md`).

## Quick start

In the repository to be checked:

```bash
caliper gate                          # uncommitted changes, or HEAD, against the default branch
caliper gate --base origin/main --head HEAD
caliper gate --shadow                 # report only, always exit 0
caliper gate --format markdown --output sarif=caliper.sarif
caliper scan                          # audit the whole tree
caliper scan --full --window 14d      # with churn from git history
caliper init                          # starter policy, contract and shadow-mode CI workflow
```

The workflow written by `init` has to know a pinned source of Caliper, for example
`git+https://github.com/OWNER/REPOSITORY@FULL_COMMIT_SHA`. There is no default, so that CI never
installs an unverified package of the same name. Two ways to name it:

- `caliper init --package-spec SPEC` writes it into the workflow. Use this if you accept pull
  requests from forks. An unpinned source is refused.
- The repository variable `CALIPER_PACKAGE_SPEC`, without the option. GitHub does not pass it to
  pull requests from forks, so their gate fails.

| Command | Purpose |
| :- | :- |
| `gate`, `scan` | Judge a change; audit a tree |
| `mcp` | MCP server on stdio |
| `init`, `doctor` | Starter files; check engines and offline data |
| `registry refresh`, `registry status` | Offline package-name filters |
| `shadow label`, `export`, `import`, `report` | Shadow telemetry and calibration |
| `dashboard` | HTML page of tracked runs |
| `schema`, `version` | Report JSON Schema; every contract version |

Report formats: `text`, `json`, `markdown`, `sarif`, `html`, `prometheus`.

## Verdict and exit codes

Verdict precedence is BLOCK > INCOMPLETE > REVIEW > PASS.

| Verdict | Meaning | Exit code |
| :- | :- | :- |
| PASS | No finding that needs action | 0 |
| BLOCK | Do not merge | 1 |
| INCOMPLETE | Part of the analysis did not run; the change is not verified | 3 (see below) |
| REVIEW | A person has to sign off | 4, or 0 with `--approved` |

Exit code 2 is a usage or internal error. Shadow mode always exits 0 on a completed run.

An INCOMPLETE from a security engine exits 3. One from an advisory engine keeps the INCOMPLETE
verdict but fails open: the run can exit 0. The 0-5 scores in the report are an uncalibrated summary and never affect the verdict.

## Configuration

`caliper.policy.yaml` overrides any part of `config/policy.yaml`; `caliper.arch.yaml` declares
layers, forbidden imports and cycle severity. In `gate`, both are read from the base ref, so a
change cannot weaken the gate that judges it. A change to either file, to CODEOWNERS, to a
workflow or local action that calls Caliper or to a file listed in the policy key `governed_paths` raises CFG-001
(REVIEW). Protect these files, and all of `.github/`, with CODEOWNERS.

## Use from a coding agent

`caliper mcp` lets Claude Code, Cursor or Codex check a change before proposing it. For Claude Code:

```bash
claude mcp add caliper -- caliper mcp
```

Other clients and a text for your `CLAUDE.md`: [Coding Agents](wiki/Coding-Agents.md).

## Limits

- **Uncalibrated.** Every threshold, weight and list is a starting heuristic. The accuracy targets
  of the design (BLOCK precision at least 90 %, at most 0.5 false blocks per 100 PRs) have not
  been measured on pull requests.
- **Injection flows** were right in 59 of 70 cases on code the rules had not seen, and found 59 of
  122 flaws. That is why SVD-001 is not enforced, and why a pass does not show that code is free of
  vulnerabilities ([Accuracy](wiki/Accuracy.md)).
- **Test gaming.** Of 73 hacks the rules had not seen, 48 were reported, but only 6 of the 36 that
  deserve a BLOCK were proven. TIR-001 is not enforced either: it asks for review.
- **Languages.** Python and TypeScript/JavaScript only. Secret scanning covers all files.
- **API hallucination** is checked for Python only, against the standard library and libraries
  installed in the project's environment.
- **Type escape hatches** are counted from syntax; Rust is not covered.
- **Semantic clones.** Only an optional structural similarity stage, off by default.
- **CodeQL** is optional and not bundled. Caliper reads its SARIF (`CALIPER_CODEQL_SARIF`), or runs
  an installed `codeql` when the policy makes the engine required. Not exercised with a real
  CodeQL installation.
- **Smell density** is a static count, not the logit-based Propensity Smelly Score.
- **Network.** Package checks need the public registries, or offline filters younger than 7 days.
  Without either, the gate is INCOMPLETE.
- **Licence.** None has been chosen yet, so no rights to use or redistribute are granted.
- A gate is not a review. A PASS means no rule fired, not that the change is correct.

## Documentation

Start with the [wiki](wiki/Home.md): short pages with diagrams. It is written in `wiki/` and published
to the GitHub wiki with `uv run python build_tools/publish_wiki.py --push`.

| | |
| :- | :- |
| Use it | [Getting Started](wiki/Getting-Started.md), [Verdicts](wiki/Verdicts.md), [What It Checks](wiki/What-It-Checks.md), [Rolling Out](wiki/Rolling-Out.md), [Troubleshooting](wiki/Troubleshooting.md) |
| Understand it | [How It Works](wiki/How-It-Works.md), [Accuracy](wiki/Accuracy.md), [Releases](wiki/Releases.md) |
| Look things up | [Metrics](wiki/Metrics-Reference.md), [Operations](wiki/Operations-Reference.md), [Versioning](wiki/Versioning-Standard.md), [Design](wiki/Design-Decisions.md), [report schema changes](docs/SCHEMA_CHANGELOG.md) |
| Work on it | [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md) |
