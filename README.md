<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/caliper-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/caliper-logo-light.svg">
    <img alt="Caliper" src="docs/assets/caliper-logo-light.svg" width="340">
  </picture>
</p>

<p align="center">
  <strong>Deterministic, evidence-first code-quality, architecture, and integrity gate for AI-agent pull requests.</strong>
</p>

<p align="center">
  <a href="https://github.com/AmanThuL/CALIPER/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/AmanThuL/CALIPER/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Status: Beta" src="https://img.shields.io/badge/status-beta-d97706">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white">
  <img alt="Analyses: Python | TS/JS" src="https://img.shields.io/badge/analyses-Python%20%7C%20TS%2FJS-0f766e">
  <img alt="MCP Ready" src="https://img.shields.io/badge/MCP-ready-6f42c1">
  <a href="https://github.com/AmanThuL/CALIPER/wiki"><img alt="Wiki" src="https://img.shields.io/badge/docs-wiki-0969da"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-16a34a"></a>
</p>

Current version: `1.0.0b1`

Caliper compares two git trees, judges only what a change introduces, and returns one verdict with file, line, and evidence for every finding. It never imports or executes the analysed code, and no LLM takes part in a verdict.

> [!NOTE]
> **Beta release.** No rule or threshold has been calibrated on real team pull requests yet. Start in `--shadow` mode ([Rolling Out](https://github.com/AmanThuL/CALIPER/wiki/Rolling-Out)).

## What It Checks

For **Python** and **TypeScript/JavaScript** (secret scanning covers all files):

| Pillar | Checks & default band |
| :--- | :--- |
| **Supply chain** | Invented packages (`PHR-001` `BLOCK`), unproven packages & unknown Python APIs (`PHR-007` / `PHR-003` `REVIEW`) |
| **Security & secrets** | Verified secrets (`SVD-005` `BLOCK`), traced injection flows (`SVD-001` `BLOCK`, unenforced), high-severity heuristics (`SVD-002` `REVIEW`) |
| **Test integrity** | Confirmed oracle hacks (`TIR-001` `BLOCK`, unenforced), removed/weakened assertions, added skips, suspected hacks (`TIR-002..004` `REVIEW`) |
| **Architecture** | Forbidden rules with `severity: block` (`ARCH-001` `BLOCK`), layer violations & new import cycles (`AEI-001` / `MCD-001` `REVIEW`) |
| **Structure & hygiene** | Cognitive complexity (`CoC`), clones (`SC`), God Modules (`GM`), dead code (`GCR`), type escape hatches (`TSI`), code smells (`SSD`) |
| **Gate protection** | Edits to policy, contract, `CODEOWNERS`, or Caliper workflows (`CFG-001`), excluded/obscured source & links (`CFG-002..004` `REVIEW`) |

Full rule catalog: [What It Checks](https://github.com/AmanThuL/CALIPER/wiki/What-It-Checks).

## Verdicts & Exit Codes

Precedence: **`BLOCK` > `INCOMPLETE` > `REVIEW` > `PASS`**

| Verdict | Meaning | Exit code |
| :--- | :--- | :---: |
| **PASS** | No finding that needs action | `0` |
| **BLOCK** | Do not merge | `1` |
| **INCOMPLETE** | Part of the analysis did not run; change is unverified | `3` |
| **REVIEW** | Human sign-off required | `4` (`0` with `--approved`) |

Exit `2` is a usage or internal error; `--shadow` always exits `0` on a completed run. Security-engine `INCOMPLETE` fails closed (`3`), while advisory-engine `INCOMPLETE` keeps the verdict and fails open (`0`). The 0–5 scores are an uncalibrated advisory summary and never affect the verdict.

## Install

Requires **Python 3.12+**, `git`, and [uv](https://docs.astral.sh/uv/) (Java is optional, used only by PMD). Not published to PyPI yet — install from a checkout:

```bash
uv tool install --constraints <(uv export --frozen --no-dev --no-emit-project --no-hashes) .
install-engines     # pinned Biome and PMD, SHA-256 verified
caliper doctor      # verify every required engine is "ok"
```

For development setup (`uv sync`, tests, checks), see [CONTRIBUTING.md](CONTRIBUTING.md).

## Quick Start

```bash
caliper gate                              # uncommitted changes, or HEAD, vs. default branch
caliper gate --base origin/main --head HEAD
caliper gate --shadow                     # report only, always exit 0
caliper gate --format markdown --output sarif=caliper.sarif
caliper scan --full --window 14d          # full-tree audit with git churn
caliper init --package-spec SPEC          # starter policy, contract & shadow-mode workflow
```

| Command | Purpose |
| :--- | :--- |
| `gate`, `scan` | Judge a change; audit a full tree |
| `mcp` | Run the MCP server on stdio |
| `init`, `doctor` | Scaffold config/workflow; check engines & offline data |
| `registry refresh`, `registry status` | Manage offline package-name Bloom filters |
| `shadow label`, `export`, `import`, `report` | Shadow telemetry and calibration |
| `dashboard`, `schema`, `version` | Trend HTML page; JSON Schema; contract versions |

Output formats: `text`, `json`, `markdown`, `sarif`, `html`, `prometheus`.

## Use from Coding Agents (MCP)

`caliper mcp` lets Claude Code, Cursor, or Codex self-check changes before proposing them:

```bash
claude mcp add caliper -- caliper mcp
```

Cursor, Codex, and prompt snippets for `AGENTS.md` / `CLAUDE.md`: [Coding Agents](https://github.com/AmanThuL/CALIPER/wiki/Coding-Agents).

## Configuration & Governance

- **`caliper.policy.yaml`** overrides defaults in `config/policy.yaml`; **`caliper.arch.yaml`** defines layers, forbidden imports, and cycle severity.
- In `gate`, both files are read from the **base ref** so a change cannot weaken its own gate. Protect `.github/`, `caliper.policy.yaml`, and `caliper.arch.yaml` with `CODEOWNERS`.
- `caliper init` requires a pinned source (`--package-spec SPEC`, recommended for fork PRs, or repo variable `CALIPER_PACKAGE_SPEC`) so CI never installs an unverified package of the same name.

## Known Limits

- **Uncalibrated.** All thresholds, weights, and lists are starting heuristics; `BLOCK` targets (>= 90% precision, <= 0.5 false blocks per 100 PRs) have not yet been measured on real PRs.
- **Injection flows (`SVD-001`):** 59/70 precision and 59/122 recall on unseen code — ships unenforced (`REVIEW`).
- **Test gaming (`TIR-001`):** 48/73 unseen hacks reported, 6/36 worst hacks proven — ships unenforced (`REVIEW`).
- **Languages:** Python and TypeScript/JavaScript only (secret scanning covers all files). API hallucination checks (`PHR-003`) are Python-only; Rust escape hatches are not covered.
- **Optional engines:** CodeQL (`CALIPER_CODEQL_SARIF` or `codeql` on `PATH`) is not bundled or yet tested with a real installation; structural semantic clones are off by default; smell density is static (not logit-based PSC).
- **Network:** Package checks require public registries or offline filters younger than 7 days; otherwise the run is `INCOMPLETE`.
- A gate is not a review — `PASS` means no rule fired, not that a change is correct.

## Documentation

| | |
| :--- | :--- |
| **Use it** | [Getting Started](https://github.com/AmanThuL/CALIPER/wiki/Getting-Started) · [Verdicts](https://github.com/AmanThuL/CALIPER/wiki/Verdicts) · [What It Checks](https://github.com/AmanThuL/CALIPER/wiki/What-It-Checks) · [Rolling Out](https://github.com/AmanThuL/CALIPER/wiki/Rolling-Out) · [Troubleshooting](https://github.com/AmanThuL/CALIPER/wiki/Troubleshooting) |
| **Understand it** | [How It Works](https://github.com/AmanThuL/CALIPER/wiki/How-It-Works) · [Accuracy](https://github.com/AmanThuL/CALIPER/wiki/Accuracy) · [Releases](https://github.com/AmanThuL/CALIPER/wiki/Releases) |
| **Reference** | [Metrics](https://github.com/AmanThuL/CALIPER/wiki/Metrics-Reference) · [Operations](https://github.com/AmanThuL/CALIPER/wiki/Operations-Reference) · [Versioning](https://github.com/AmanThuL/CALIPER/wiki/Versioning-Standard) · [Design Decisions](https://github.com/AmanThuL/CALIPER/wiki/Design-Decisions) · [Schema Changelog](docs/SCHEMA_CHANGELOG.md) |
| **Contribute** | [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
