# Changelog

All notable changes to Caliper. The format is [Keep a Changelog](https://keepachangelog.com/);
versions follow `docs/VERSIONING.md`.

## [Unreleased]

First beta, `1.0.0b1`. No rule or threshold is calibrated on real pull requests; run it in
shadow mode.

### Added

- `caliper gate` for a change and `caliper scan` for a tree, with verdicts PASS, REVIEW, BLOCK and
  INCOMPLETE and exit codes 0, 4, 1 and 3.
- 12 metrics and 4 sub-metrics for Python and TypeScript/JavaScript (`docs/METRICS.md`): package
  and Python API hallucination, security findings and secrets, test tampering, import cycles,
  layer contracts, clones, complexity, dead code, smells, type escape hatches, churn and PR scope.
- Report schema `1.1`, with `text`, `json`, `markdown`, `sarif`, `html` and `prometheus` output.
- MCP server (`caliper mcp`, `caliper-mcp`) with five tools.
- `caliper init` (starter policy, contract and shadow-mode GitHub workflow), `doctor`, `registry
  refresh` and `status`, `shadow label`, `export`, `import` and `report`, `dashboard`, `schema`,
  `version`.
- `install-engines` for pinned, checksum-verified Biome and PMD.
- A release versioning standard (`docs/VERSIONING.md`) and `build_tools/release.py`, which checks
  it.

### Known limitations

- Accuracy targets (precision, recall, false-alert budget) and latency targets are not measured.
- The optional CodeQL adapter is not exercised with a real CodeQL installation.
- Semantic clone detection is limited to an optional structural stage.
- API symbols are checked for Python only.
- Not published to PyPI.

[Unreleased]: https://github.com/AmanThuL/CALIPER/commits/main
