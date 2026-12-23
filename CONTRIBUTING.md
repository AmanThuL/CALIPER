# Contributing

## Setup

Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run install-engines     # external engine binaries, into engine/
uv run pytest -q
```

Before a change goes to `main`, by pull request or by a maintainer's direct push:

```bash
uv run ruff check . && uv run ruff format --check . && uv run pyright
uv run python build_tools/release.py check
```

`docs/DESIGN.md` is the binding contract between the design document and the code. A change that
departs from it updates it in the same change.

CI runs on every pushed branch, so a change can be tested on a branch before it is pushed to
`main`. The questions in `.github/PULL_REQUEST_TEMPLATE.md` apply to both ways.

## Rules for the gate itself

- The analysed repository is untrusted. Never import or execute its code, honour its tool
  configuration or suppressions, or pass it through a shell.
- A tool that fails makes the run INCOMPLETE. It never produces "no findings".
- Pull-request mode judges only what the change introduces. A false BLOCK is the worst defect.
- Equal inputs give equal reports: sorted output, no clock or randomness in results.
- Formulas live in `caliper/core/scoring.py`; rule bands and thresholds in `config/policy.yaml`.

## Tests

Tests live in `test/<area>/`, use pytest and hypothesis, and need no network. A detection change
needs a case it must catch and a similar one it must not.

End-to-end fixtures are in `sample/<case>/`: a `base/` tree, the `head/` tree a change produces,
and `expected.yaml` with the verdict, exit code, the exact gating rules and the package names the
offline registry index contains. `test/golden/` runs each through the whole pipeline. Do not put
anything shaped like a real secret in a fixture; assemble such strings at run time in a test.

## Commits, changelog and releases

Commit headers follow [Conventional Commits](https://www.conventionalcommits.org/); they drive
`release.py next`. A change users can see gets an entry under `Unreleased` in `CHANGELOG.md`,
under `### Gate behaviour` if it can change a verdict. How versions are chosen, what counts as
breaking and how a release is made is in `docs/VERSIONING.md`.

`check` compares every default of `config/policy.yaml` and `config/languages.yaml` with the last
final release. If it says "classify this", add the entry it prints to the changelog.

Raising or lowering a dependency minimum in `pyproject.toml` needs a green `lowest-dependencies`
job. The dated name lists in `config/registry/` are regenerated with
`uv run python build_tools/refresh_registry_data.py`; review the diff like code.

A new rule needs an ID that was never used, a `warning` or `info` band, an entry in
`docs/METRICS.md`, and `release.py snapshot`.
