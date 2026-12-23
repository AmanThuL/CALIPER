"""What each manifest and lockfile format declares, and where."""

from __future__ import annotations

import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.ingest.manifests import (
    SourceKind,
    inline_script_manifest,
    manifest_kind,
    parse_manifests,
)


def parse(files: dict[str, str]):
    data = {path: text.encode() for path, text in files.items()}
    return parse_manifests(data, data.get)


def declared(files: dict[str, str]) -> dict[str, SourceKind]:
    return {d.name: d.kind for d in parse(files).declarations}


def test_pyproject_sections_and_uv_sources() -> None:
    text = """
[build-system]
requires = ["hatchling"]

[project]
name = "My_App"
dependencies = ["Requests>=2", "pinned-local"]
[project.optional-dependencies]
extra = ["rich; python_version > '3.9'"]
[dependency-groups]
dev = ["pytest", {include-group = "other"}]

[tool.uv.sources]
pinned-local = { path = "../pinned-local" }
"""
    result = parse({"pyproject.toml": text})
    kinds = {d.name: d.kind for d in result.declarations}
    assert set(kinds) == {"hatchling", "requests", "pinned-local", "rich", "pytest"}
    assert kinds["pinned-local"] is SourceKind.LOCAL
    assert kinds["requests"] is SourceKind.REGISTRY
    assert ("pypi", "my-app") in result.local_names
    (requests,) = [d for d in result.declarations if d.name == "requests"]
    assert (requests.path, requests.line) == ("pyproject.toml", 7)


def test_poetry_sources() -> None:
    text = """
[tool.poetry]
name = "app"
[tool.poetry.dependencies]
python = "^3.11"
httpx = "^0.27"
from-git = { git = "https://example.com/r.git" }
from-path = { path = "libs/x" }
[tool.poetry.group.dev.dependencies]
mypy = "*"
"""
    kinds = declared({"pyproject.toml": text})
    assert kinds == {
        "httpx": SourceKind.REGISTRY,
        "from-git": SourceKind.VCS,
        "from-path": SourceKind.LOCAL,
        "mypy": SourceKind.REGISTRY,
    }


def test_requirements_options_urls_and_includes() -> None:
    files = {
        "requirements.txt": "-r requirements/base.txt\n-c constraints.txt\n"
        "--index-url https://pypi.org/simple\n"
        "flask==3.0 \\\n    --hash=sha256:" + "0" * 64 + "\n"
        "git+https://example.com/a.git#egg=from-vcs\n"
        "https://example.com/pkg-1.0.tar.gz\n"
        "-e ./local-lib\n"
        'colorama; sys_platform == "win32"  # why\n',
        "requirements/base.txt": "click\n",
        "constraints.txt": "urllib3<3\n",
    }
    result = parse(files)
    by_name = {d.name: d for d in result.declarations}
    assert by_name["flask"].kind is SourceKind.REGISTRY
    assert by_name["flask"].line == 4
    assert by_name["from-vcs"].kind is SourceKind.VCS
    assert {"click", "colorama"} <= set(by_name)
    assert by_name["urllib3"].constraint
    assert not result.notes


def test_extra_index_is_recorded_without_credentials() -> None:
    url = "https://user:" + "hunter2" + "@pkgs.internal.example/simple"
    result = parse({"requirements.txt": f"--extra-index-url {url}\nlib\n"})
    (index,) = result.indexes
    assert not index.public
    assert "hunter2" not in index.url


def test_prose_named_like_requirements_is_not_a_manifest() -> None:
    result = parse({"docs/requirements.txt": "The system must\nrespond quickly to users.\n"})
    assert result.declarations == []
    assert [n.code for n in result.notes] == ["NOT_A_REQUIREMENTS_FILE"]


def test_checksum_files_are_not_package_lists() -> None:
    result = parse({"generate-requirements.txt": "704c83c55ec9373b731778d8e455a383\n"})
    assert result.declarations == []


def test_setup_py_is_read_without_running_it() -> None:
    text = """
raise SystemExit("must not run")
from setuptools import setup
BASE = ["six"]
setup(name="x", install_requires=BASE + ["attrs>=1"], extras_require={"t": ["pytest"]})
"""
    assert set(declared({"setup.py": text})) == {"six", "attrs", "pytest"}


def test_setup_cfg_and_pipfile() -> None:
    cfg = """
[options]
install_requires =
    six
    enum34; python_version < "3.4"
[options.extras_require]
dev = tox
"""
    assert set(declared({"setup.cfg": cfg})) == {"six", "enum34", "tox"}
    pipfile = '[packages]\nrequests = "*"\nlocal = {path = "."}\n[dev-packages]\nblack = "*"\n'
    kinds = declared({"Pipfile": pipfile})
    assert kinds["local"] is SourceKind.LOCAL
    assert kinds["black"] is SourceKind.REGISTRY


def test_package_json_protocols_and_aliases() -> None:
    text = """{
  "name": "web",
  "dependencies": {
    "react": "^19", "ws-pkg": "workspace:*", "filed": "file:../x", "linked": "link:../y",
    "gitted": "github:org/repo", "tarred": "https://example.com/t.tgz",
    "alias": "npm:@scope/real@^1"
  },
  "devDependencies": {"vitest": "1"},
  "peerDependencies": {"vue": "*"},
  "optionalDependencies": {"fsevents": "*"}
}"""
    result = parse({"package.json": text})
    kinds = {d.name: d.kind for d in result.declarations}
    assert kinds["@scope/real"] is SourceKind.REGISTRY
    assert kinds["ws-pkg"] is SourceKind.LOCAL
    assert kinds["filed"] is SourceKind.LOCAL
    assert kinds["linked"] is SourceKind.LOCAL
    assert kinds["gitted"] is SourceKind.VCS
    assert kinds["tarred"] is SourceKind.URL
    assert {"react", "vitest", "vue", "fsevents"} <= set(kinds)
    assert "alias" in result.aliases


def test_npmrc_scoped_registry_marks_the_scope_private() -> None:
    files = {
        ".npmrc": "@acme:registry=https://npm.acme.example/\n",
        "package.json": '{"dependencies": {"@acme/ui": "1", "left-pad": "1"}}',
    }
    assert declared(files) == {"@acme/ui": SourceKind.PRIVATE, "left-pad": SourceKind.REGISTRY}


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("uv.lock", '[[package]]\nname = "idna"\nversion = "3"\n'
         'source = { registry = "https://pypi.org/simple" }\n'),
        ("poetry.lock", '[[package]]\nname = "idna"\nversion = "3"\n'),
        ("Pipfile.lock", '{"default": {"idna": {"version": "==3"}}, "develop": {}}'),
    ],
)  # fmt: skip
def test_python_lockfiles_are_transitive_declarations(path: str, text: str) -> None:
    (declaration,) = parse({path: text}).declarations
    assert (declaration.name, declaration.locked, declaration.ecosystem) == ("idna", True, "pypi")


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("package-lock.json", '{"lockfileVersion": 3, "packages": {"node_modules/@a/b": '
         '{"version": "1.0.0"}}}'),
        ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  '@a/b@1.0.0': {}\n"),
        ("pnpm-lock.yaml", "---\nlockfileVersion: '9.0'\n---\nlockfileVersion: '9.0'\n"
         "packages:\n  '@a/b@1.0.0': {}\n"),
        ("yarn.lock", '# yarn lockfile v1\n\n"@a/b@^1.0.0":\n  version "1.0.0"\n'),
        ("yarn.lock", '__metadata:\n  version: 8\n\n"@a/b@npm:^1.0.0":\n  version: 1.0.0\n'
         '  resolution: "@a/b@npm:1.0.0"\n'),
    ],
)  # fmt: skip
def test_javascript_lockfiles(path: str, text: str) -> None:
    result = parse({path: text})
    assert {(d.name, d.locked) for d in result.declarations} == {("@a/b", True)}
    assert not result.notes


@pytest.mark.parametrize(
    "path",
    ["pyproject.toml", "package.json", "package-lock.json", "uv.lock", "pnpm-lock.yaml",
     "Pipfile.lock", "setup.cfg", "setup.py"],
)  # fmt: skip
def test_malformed_manifest_is_a_problem_not_a_crash(path: str) -> None:
    result = parse({path: "{[ not = valid ((\n  - x: ["})
    assert result.declarations == []
    assert path in result.unparsed


@given(st.binary(max_size=300), st.sampled_from(
    ["pyproject.toml", "package.json", "requirements.txt", "yarn.lock", "setup.py", "uv.lock"]
))  # fmt: skip
def test_arbitrary_bytes_never_raise(data: bytes, path: str) -> None:
    parse_manifests([path], {path: data}.get)


def test_inline_script_metadata_starts_after_a_block_that_never_ends() -> None:
    block = b"# /// script\n# dependencies = ['six']\n# ///\n"
    started = time.process_time()
    result = inline_script_manifest("a.py", b"# /// script\n" * 50_000 + b"\n" + block)
    assert [d.name for d in result.declarations] == ["six"]
    assert time.process_time() - started < 2


def test_inline_script_metadata() -> None:
    script = b'# /// script\n# dependencies = [\n#   "rich",\n# ]\n# ///\nimport rich\n'
    (declaration,) = inline_script_manifest("tool.py", script).declarations
    assert (declaration.name, declaration.path) == ("rich", "tool.py")


@pytest.mark.parametrize(
    ("path", "is_manifest"),
    [
        ("requirements-dev.txt", True),
        ("deploy/requirements/prod.in", True),
        ("sub/package.json", True),
        ("notes.txt", False),
        ("src/package.py", False),
    ],
)
def test_manifest_recognition(path: str, is_manifest: bool) -> None:
    assert (manifest_kind(path) is not None) is is_manifest
