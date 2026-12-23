# Getting Started

You need Python 3.12 or later, git and [uv](https://docs.astral.sh/uv/).

```mermaid
flowchart LR
    A["1. Install"] --> B["2. Check the setup<br/>caliper doctor"] --> C["3. Judge a change<br/>caliper gate"] --> D["4. Add it to CI<br/>caliper init"]
```

## 1. Install

Caliper is not on PyPI yet. From a checkout of this repository:

```bash
uv tool install --constraints <(uv export --frozen --no-dev --no-emit-project --no-hashes) .
install-engines
```

`install-engines` downloads two extra tools, Biome and PMD, and verifies them. PMD needs Java.

## 2. Check the setup

```bash
caliper doctor
```

Every required engine should say `ok`.

## 3. Judge a change

Run this in the repository you want to check:

```bash
caliper gate                      # your uncommitted changes, or the last commit
caliper gate --base origin/main   # this branch against main
caliper scan                      # the whole repository
```

The first line is the verdict. Each finding names a file, a line and a reason.
[Verdicts](Verdicts.md) explains what to do next.

## 4. Add it to CI

```bash
caliper init --package-spec "git+https://github.com/OWNER/REPO@FULL_COMMIT_SHA"
```

This writes three files: settings, architecture rules and a GitHub workflow. The workflow only reports
at first. Follow [Rolling Out](Rolling-Out.md) before you let it stop merges.
