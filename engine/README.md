# engine/

Pinned external engines and offline data. Only `engines.lock.json`, this file and
`.gitignore` are committed; everything downloaded here is ignored by git.

| Engine | Source | Needs | Used for |
| :- | :- | :- | :- |
| Biome | npm registry, `@biomejs/cli-<platform>` | | TS/JS smells (SSD) |
| PMD | GitHub release zip | Java | PMD-CPD clone detection (SC), optional |

Ruff, Vulture, Pyright, Semgrep and tree-sitter are Python dependencies of the package and are
locked by `uv.lock`. CodeQL and `tsc` are picked up from `PATH` if present.

## Install

```sh
uv run install-engines              # everything in the lock file
uv run install-engines --only biome
uv run install-engines --check      # verify, download nothing; exit 1 if not intact
uv run install-engines --list
```

The download honours `HTTPS_PROXY`, `NO_PROXY` and `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`. The
SHA-256 in the lock file is verified before anything is unpacked. An installed engine whose files
were changed, or whose pin changed, is installed again.

Engines go to `$CALIPER_ENGINE_DIR`, else this directory in a source checkout, else
`~/.cache/caliper/engine`:

```
bin/biome  bin/pmd          what Caliper runs
pmd-bin-<version>/          the PMD distribution
installed/<engine>.json     version and checksums of what was installed
cache/                      offline registry filters and lookup cache
```

For a host without network access, run `install-engines` on a machine of the same platform and
copy the whole directory, then point `CALIPER_ENGINE_DIR` at it.

A missing Biome makes a TS/JS analysis INCOMPLETE. Without PMD the built-in clone detector runs
(and always in the `mcp` latency profile); set `engines.pmd.required` in the policy to demand it.

## Changing a pin

1. Edit the version and every platform URL in `engines.lock.json`.
2. Download each artefact once and record its `sha256sum`. For npm packages first compare the
   `sha512` integrity published in the registry metadata.
3. Run `uv run install-engines && uv run pytest -q test/hygiene`. The tests run the real tools and
   check that every configured Biome rule still exists.
4. An engine version change can change findings, so note it in `CHANGELOG.md`
   (see `wiki/Versioning-Standard.md`).
