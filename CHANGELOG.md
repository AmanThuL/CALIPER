# Changelog

All notable changes to Caliper. The format is [Keep a Changelog](https://keepachangelog.com/);
versions follow `wiki/Versioning-Standard.md`.

## [Unreleased]

First beta, `1.0.0b1`. No rule or threshold is calibrated on real pull requests; run it in
shadow mode.

### Added

- `caliper gate` for a change and `caliper scan` for a tree, with verdicts PASS, REVIEW, BLOCK and
  INCOMPLETE and exit codes 0, 4, 1 and 3.
- 12 metrics and 4 sub-metrics for Python and TypeScript/JavaScript (`wiki/Metrics-Reference.md`): package
  and Python API hallucination, security findings and secrets, test tampering, import cycles,
  layer contracts, clones, complexity, dead code, smells, type escape hatches, churn and PR scope.
- Rules that protect the gate itself, all REVIEW: CFG-001 for a change to the policy, the contract,
  CODEOWNERS, a workflow or local action that calls Caliper or a path in the policy key `governed_paths`; CFG-002
  for a changed source file that only the built-in exclude list hides from analysis; CFG-003 for
  source that does not read as it executes; CFG-004 for symlinks and submodules that lead to code
  nobody analysed.
- SVD-005 blocks on verified secrets. SVD-001, traced SQL, command and code injection and unsafe
  deserialisation, is a BLOCK rule that ships with `enforced: false` and so asks for review: on code
  it had not seen, its precision was 84 %. Path traversal, SSRF and cross-site scripting are REVIEW,
  also with a proven path. Open redirects are warnings.
- TIR-001, confirmed test hacks, is a BLOCK rule that ships with `enforced: false`: it proved 6 of 36
  such hacks that it had not seen. Weakened, skipped and replaced tests ask for review.
- Reports say which findings would block but are not enforced. In SARIF these are warnings.
- PHR-001 blocks a declared package that its registry does not have and nothing explains. PHR-007
  asks for review where that is not proven: an undeclared import, a name that only the change itself
  explains, or one missing from the incomplete offline npm index. A manifest that the change makes
  unreadable is INCOMPLETE. Reports list what the package check did not cover.
- An engine that feeds a BLOCK rule always fails closed. A policy cannot declare it advisory.
- Runs limited by `--metrics` say so next to the verdict and enter neither the history nor the
  shadow log.
- Report schema `1.1`, with `text`, `json`, `markdown`, `sarif`, `html` and `prometheus` output.
- A wiki, written in `wiki/` and published with `build_tools/publish_wiki.py`: short pages with
  diagrams, reference pages and the literature matrix.
- MCP server (`caliper mcp`, `caliper-mcp`) with five tools.
- `caliper init` (starter policy, contract and shadow-mode GitHub workflow; `--package-spec` writes a
  pinned source of Caliper into it, which pull requests from forks need), `doctor`, `registry
  refresh` and `status`, `shadow label` (`--repository` for merged logs), `export`, `import` and
  `report` (`--policy-digest` selects the runs of one policy), `dashboard`, `schema`, `version`.
- `install-engines` for pinned, checksum-verified Biome and PMD.
- A release versioning standard (`wiki/Versioning-Standard.md`) and `build_tools/release.py`, which compares
  every default and public interface with the last release and refuses a number that is too small.
- `build_tools/refresh_registry_data.py`, which regenerates the lists of popular packages.
- Licensed under the Apache License, Version 2.0 (`LICENSE`).

### Known limitations

- Accuracy targets (precision, recall, false-alert budget) and latency targets are not measured.
- The optional CodeQL adapter is not exercised with a real CodeQL installation.
- Semantic clone detection is limited to an optional structural stage.
- API symbols are checked for Python only.
- Not published to PyPI.

### Gate behaviour

- [minor] Indirect Python dynamic imports (aliases of `importlib`, `import_module`,
  `builtins.__import__`, `sys.modules["importlib"]`, and `getattr(...)`) and aliased JS/TS
  `createRequire` now feed import-graph rules (`ARCH-001`, `AEI-001`, `MCD-001`).

[Unreleased]: https://github.com/AmanThuL/CALIPER/commits/main
