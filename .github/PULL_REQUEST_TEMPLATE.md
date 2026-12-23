## What and why

## Release impact

See `wiki/Versioning-Standard.md` section 4. Tick one.

- [ ] MAJOR: the default gate gets stricter or protects less, or a public contract is removed or
      changes meaning
- [ ] MINOR: additive, loosening, a detection fix or an engine change
- [ ] PATCH: cannot turn a passing change into a failing one
- [ ] No release impact (docs, tests, CI)

Commit headers follow Conventional Commits; a breaking change carries `!` or `BREAKING CHANGE:`,
and a detection change that is not a feature carries `Gate-Behaviour:`.

## Checks

- [ ] `uv run pytest -q`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`
- [ ] `uv run python build_tools/release.py check` (run `release.py snapshot` for an intended
      contract change and explain it above; declare what it asks to classify)
- [ ] `CHANGELOG.md` Unreleased entry, under `Gate behaviour` if a verdict can change
- [ ] Report schema change: `SCHEMA_VERSION` bumped and `docs/SCHEMA_CHANGELOG.md` updated
- [ ] CLI or MCP change: output and behaviour stay compatible (the tooling only compares names,
      defaults and choices)
- [ ] New or changed detection: positive and negative fixtures, and no new false BLOCK
