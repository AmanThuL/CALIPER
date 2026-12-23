"""Forms of declaring a dependency that are easy to overlook, and text that only looks odd."""

from __future__ import annotations

import time
from collections.abc import Mapping

import pytest

from caliper.ingest.manifests import LockCache, Manifests, SourceKind, parse_manifests


def parse(files: Mapping[str, str | bytes]) -> Manifests:
    data = {p: t.encode() if isinstance(t, str) else t for p, t in files.items()}
    return parse_manifests(list(data), data.get)


def names(files: Mapping[str, str | bytes]) -> set[str]:
    return {d.name for d in parse(files).declarations}


# -- requirements files ------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "path"),
    [
        ("-r deps/prod.txt", "deps/prod.txt"),
        ("-rdeps/base.pip", "deps/base.pip"),
        ("--pre -r more.md", "more.md"),
        ("--requirement=build/list", "build/list"),
        ("--constr build/list", "build/list"),
        ("-c pins.lst", "pins.lst"),
    ],
)
def test_includes_are_followed_whatever_the_file_is_called(line: str, path: str) -> None:
    data = {"requirements.txt": f"six\n{line}\n".encode(), path: b"wanted\n"}
    # Only the file with a known name is handed over; the other is found by reading.
    result = parse_manifests(["requirements.txt"], data.get)
    assert {d.name for d in result.declarations} == {"six", "wanted"}
    assert result.includes == {path: {"requirements.txt"}}


def test_includes_end_in_cycles_and_at_the_edge_of_the_repository() -> None:
    result = parse(
        {
            "requirements.txt": "-r a.txt\n-r ../../etc/passwd\n-r /etc/passwd\n-r gone.txt\n",
            "a.txt": "one\n-r requirements.txt\n-r a.txt\n",
        }
    )
    assert {d.name for d in result.declarations} == {"one"}
    assert {(i.line, i.reason) for i in result.open_includes} == {
        (2, "a file outside of the repository"),
        (3, "a file outside of the repository"),
        (4, "a file that is not in the repository"),
    }


def test_long_include_chains_are_cut_off_with_a_trace() -> None:
    chain = {f"f{n}.lst": f"pkg-{n}\n-r f{n + 1}.lst\n" for n in range(400)}
    data = {p: t.encode() for p, t in {"requirements.txt": "-r f0.lst\n", **chain}.items()}
    result = parse_manifests(["requirements.txt"], data.get)
    assert 100 < len(result.declarations) < 300
    assert any("more than" in i.reason for i in result.open_includes)


def test_a_remote_include_is_recorded_and_not_fetched() -> None:
    secret = "hunter" + "2"
    result = parse({"requirements.txt": f"-r https://u:{secret}@example.org/{secret}/reqs.txt\n"})
    (include,) = result.open_includes
    assert include.reason == "a file on example.org"


@pytest.mark.parametrize(
    "data",
    [
        b"# -*- coding: latin-1 -*-\n# caf\xe9\nsix\nwanted\n",
        b"# caf\xe9\nsix\nwanted\n",
        b"\xef\xbb\xbfsix\nwanted\n",
        "six\nwanted\n".encode("utf-16"),
        "six\nwanted\n".encode("utf-32"),
        b"six\nwanted -C a=b\n",
        b"six\nwanted --config-settings a=b --hash=sha256:00\n",
        b"six\nwanted \\\n  --hash=sha256:00 \\\n  --hash=sha256:11\n",
        b"six\nwanted==@VERSION@\n",
        b"six\nwanted [socks]>=1 ; python_version>'3'\n",
        b"six\nwanted @ https://files.pythonhosted.org/packages/a/b/wanted-1.0-py3-none-any.whl\n",
    ],
)
def test_text_that_pip_accepts_is_read(data: bytes) -> None:
    result = parse({"requirements.txt": data})
    assert {d.name for d in result.declarations if d.kind is SourceKind.REGISTRY} == {
        "six",
        "wanted",
    }
    assert not result.problems


def test_one_bad_line_does_not_hide_the_others() -> None:
    result = parse({"requirements.txt": "six\nwanted\na b c\n???\n"})
    assert {d.name for d in result.declarations} == {"six", "wanted"}
    assert {(p.path, p.line) for p in result.problems} == {
        ("requirements.txt", 3),
        ("requirements.txt", 4),
    }


def test_problems_never_quote_the_line() -> None:
    secret = "s3cr3t" + "pass"
    text = f'[project]\nname = "a"\ndependencies = ["https://bob:{secret}@h.example/x.whl"]\n'
    cfg = f"[options]\ninstall_requires =\n  git+https://{secret}@github.com/a/b\n"
    result = parse(
        {
            "pyproject.toml": text,
            "setup.cfg": cfg,
            "requirements.txt": f"--index-url https://h.example/{secret}/simple\n"
            f"a b {secret}\nhttps://{secret}@h.example/x\n",
        }
    )
    printed = [p.reason for p in result.problems] + [n.message for n in result.notes]
    assert len(result.problems) == 3
    assert secret not in " ".join(printed)
    assert [i.host for i in result.indexes] == ["h.example"]


def test_a_directory_of_wheels_is_not_an_index() -> None:
    result = parse({"requirements.txt": "--find-links ./wheels\n-f file:///srv/wheels\nsix\n"})
    assert result.indexes == []


# -- Python project files ----------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        'setup(install_requires="""\n    six\n    wanted>=1\n""")',
        'r = ["six"]\nr.append("wanted")\nsetup(install_requires=r)',
        'r = ["six"]\nr.extend(["wanted"])\nsetup(install_requires=r)',
        'r = ["six"]\nr += ["wanted"]\nsetup(install_requires=r)',
        'V = "1"\nsetup(install_requires=["six", f"wanted=={V}"])',
        'V = "1"\nsetup(install_requires=["six", "wanted==%s" % V])',
        'V = "1"\nsetup(install_requires=["six", "wanted=={}".format(V)])',
        'V = "1"\nsetup(install_requires=["six", "wanted==" + V])',
        'args = {"install_requires": ["six", "wanted"]}\nsetup(**args)',
        'args = dict(install_requires=["six", "wanted"])\nsetup(**args)',
        'extras = {}\nextras["x"] = ["wanted"]\nsetup(install_requires=["six"], '
        "extras_require=extras)",
    ],
)
def test_dependencies_built_in_setup_py(body: str) -> None:
    assert names({"setup.py": f"from setuptools import setup\n{body}\n"}) == {"six", "wanted"}


def test_setup_under_another_name() -> None:
    text = 'from setuptools import setup as s\ns(install_requires=["wanted"])\n'
    assert names({"setup.py": text}) == {"wanted"}


def test_a_name_completed_at_run_time_is_not_judged() -> None:
    text = 'from setuptools import setup\nsetup(install_requires=["acme-core" + SUFFIX, "six"])\n'
    result = parse({"setup.py": text})
    assert {d.name for d in result.declarations} == {"six"}
    assert [n.code for n in result.notes] == ["DYNAMIC_SETUP"]


@pytest.mark.parametrize(
    "files",
    [
        {
            "pyproject.toml": '[tool.setuptools.dynamic]\ndependencies = {file = ["deps.lst"]}\n',
            "deps.lst": "wanted\n",
        },
        {"setup.cfg": "[options]\ninstall_requires = file: deps.lst\n", "deps.lst": "wanted\n"},
        {"setup.cfg": "[options]\ninstall_requires = wanted; six\n"},
        {"pyproject.toml": '[tool.rye]\ndev-dependencies = ["wanted>=1"]\n'},
        {"pyproject.toml": '[tool.pixi.pypi-dependencies]\nwanted = "*"\n'},
        {"pixi.toml": '[feature.x.pypi-dependencies]\nwanted = {version = "*"}\n'},
        {"pdm.lock": '[[package]]\nname = "wanted"\nversion = "1"\n'},
        {"pylock.toml": 'lock-version = "1.0"\n[[packages]]\nname = "wanted"\nversion = "1"\n'},
        {"reqs.txt": "wanted\n"},
        {"pyproject.toml": '[tool.hatch.build.hooks.custom]\ndependencies = ["wanted"]\n'},
        {"pyproject.toml": '[tool.hatch.build.targets.wheel.hooks.x]\ndependencies = ["wanted"]'},
        {"pyproject.toml": '[tool.uv.extra-build-dependencies]\nx = [{requirement = "wanted"}]'},
        {"conda.yaml": "dependencies:\n  - python\n  - pip:\n    - wanted\n"},
    ],
)
def test_less_common_python_declarations(files: dict[str, str]) -> None:
    assert "wanted" in names(files)


def test_conda_and_ros_names_are_kept_apart() -> None:
    result = parse(
        {
            "environment.yml": "dependencies:\n  - conda-forge::hoomd=4\n  - python>=3.10\n",
            "ws/package.xml": "<package><name>nav</name><exec_depend>geometry_msgs</exec_depend>"
            "</package>",
        }
    )
    assert result.declarations == []
    assert {"hoomd", "nav", "geometry-msgs"} <= result.foreign_names


def test_compiled_modules_need_their_sources() -> None:
    setup = (
        "from setuptools import Extension, setup\n"
        'setup(ext_modules=[Extension("fast.core", ["src/core.c"]), Extension("ghost", ["no.c"])])'
    )
    files = {
        "setup.py": setup,
        "src/core.c": "",
        "rs/Cargo.toml": '[package]\nname = "my-crate"\n',
        "rs/src/lib.rs": "",
        "x/Cargo.toml": '[lib]\nname = "phantom"\n',
        "Cargo.toml": '[lib]\nname = "top"\npath = "lib.rs"\n',
        "lib.rs": "",
    }
    assert parse(files).modules == {"fast", "my_crate", "top"}


def test_uv_sources_hold_for_their_own_project_only() -> None:
    source = '[tool.uv.sources]\nwanted = {git = "https://example.com/w"}\n'
    result = parse({"examples/x/pyproject.toml": source, "requirements.txt": "wanted\n"})
    (declaration,) = result.declarations
    assert declaration.kind is SourceKind.REGISTRY


def test_uv_sources_of_the_workspace_root_reach_its_members() -> None:
    root = (
        '[tool.uv.workspace]\nmembers = ["packages/*"]\n'
        "[tool.uv.sources]\nshared = {workspace = true}\n"
    )
    member = '[project]\nname = "%s"\ndependencies = ["shared"]\n'
    result = parse({"pyproject.toml": root, "packages/a/pyproject.toml": member % "a",
                    "other/pyproject.toml": member % "b"})  # fmt: skip
    kinds = {d.path: d.kind for d in result.declarations}
    assert kinds == {
        "packages/a/pyproject.toml": SourceKind.LOCAL,
        "other/pyproject.toml": SourceKind.REGISTRY,
    }


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("pyproject.toml", '[project]\ndependencies=["wanted"]\n[tool.uv.sources]\n'
         'wanted = {index = "nowhere"}\n'),
        ("pyproject.toml", '[tool.poetry.dependencies]\n'
         'wanted = {version = "1", source = "nowhere"}\n'),
        ("Pipfile", '[packages]\nwanted = {version = "*", index = "nowhere"}\n'),
    ],
)  # fmt: skip
def test_an_index_nobody_defines_explains_nothing(path: str, text: str) -> None:
    (declaration,) = parse({path: text}).declarations
    assert declaration.kind is SourceKind.REGISTRY


# -- npm ---------------------------------------------------------------------


def test_a_byte_that_is_not_text_does_not_hide_package_json() -> None:
    data = b'{"description": "caf\xe9", "dependencies": {"wanted": "1"}}'
    assert names({"package.json": data}) == {"wanted"}


def test_catalog_references_mean_what_the_catalog_says() -> None:
    workspace = (
        "packages: ['apps/*']\ncatalog:\n  '@typescript/native': npm:typescript@~7.0.2\n"
        "  react: ^19\ncatalogs:\n  old:\n    react: npm:react-legacy@17\n"
    )
    app = (
        '{"dependencies": {"@typescript/native": "catalog:", "react": "catalog:", '
        '"preact": "catalog:old"}}'
    )
    result = parse({"pnpm-workspace.yaml": workspace, "apps/web/package.json": app})
    web = {d.name: d.spec for d in result.declarations if d.path == "apps/web/package.json"}
    assert web == {"typescript": "~7.0.2", "react": "^19", "preact": ""}
    assert "@typescript/native" in result.aliases


@pytest.mark.parametrize(
    "files",
    [
        {"package.json": '{"workspaces": {"catalog": {"x": "npm:wanted@1"}}, '
         '"dependencies": {"x": "catalog:"}}'},
        {"package.yaml": "dependencies:\n  wanted: ^1.0.0\n"},
        {"deno.json": '{"imports": {"w": "npm:wanted@^1",}, // comment\n}'},
        {"bun.lock": '{"lockfileVersion": 1, "packages": {"wanted": ["wanted@1.0.0", "", {}],}}'},
        {"package.json": '{"overrides": {"a": {"b": "npm:wanted@1"}}}'},
        {"package.json": '{"pnpm": {"packageExtensions": {"a@1": {"dependencies": '
         '{"wanted": "1"}}}}}'},
        {"pnpm-workspace.yaml": "overrides:\n  a: npm:wanted@1\n"},
        {"package.json": '{"dependencies": {"w": '
         '"https://registry.npmjs.org/wanted/-/wanted-1.0.0.tgz"}}'},
    ],
)  # fmt: skip
def test_less_common_npm_declarations(files: dict[str, str]) -> None:
    found = {d.name: d.kind for d in parse(files).declarations}
    assert found["wanted"] is SourceKind.REGISTRY


@pytest.mark.parametrize(
    "files",
    [
        {"package.json": '{"dependencies": {"@std/wanted": "jsr:^1.0.8"}}'},
        {"package.json": '{"dependencies": {"x": "jsr:@std/wanted@^1.0.8"}}'},
        {"package.json": '{"overrides": {"a": {"@std/wanted@2": "jsr:3"}}}'},
        {"package.json": '{"dependencies": {"x": "npm:@jsr/std__wanted@^1"}}'},
        {"deno.json": '{"imports": {"x": "jsr:@std/wanted@^1/sub"}}'},
        {"package-lock.json": '{"packages": {"node_modules/@std/wanted": {"name": '
         '"@jsr/std__wanted", "resolved": "https://npm.jsr.io/~/11/@jsr/std__wanted/1.tgz"}}}'},
        {"pnpm-lock.yaml": "packages:\n  '@jsr/std__wanted@1.0.8':\n    resolution: {integrity: x}"},
        {"yarn.lock": '__metadata:\n  version: 8\n"@std/wanted@jsr:^1":\n'
         '  resolution: "@std/wanted@jsr:1.0.8"\n'},
    ],
)  # fmt: skip
def test_packages_of_jsr_are_none_of_npm(files: dict[str, str]) -> None:
    (declaration,) = parse(files).declarations
    assert declaration.name in ("@std/wanted", "@jsr/std__wanted")
    assert declaration.kind is SourceKind.JSR


def test_overrides_count_when_they_change_where_a_package_comes_from() -> None:
    npm = '{"overrides": {"a": "^2", "b": {"c@1": "github:x/y"}, "p>@s/d": "https://x.io/d.tgz"}}'
    assert names({"package.json": npm}) == {"c", "@s/d"}
    uv = '[tool.uv]\noverride-dependencies = ["a>=2", "b @ https://x.io/b.whl"]\n'
    assert names({"pyproject.toml": uv}) == {"b"}


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("bun.lock", '{"packages": {' + '\\"' * 50_000),
        ("deno.json", "{" + "/* " * 50_000),
        ("package.xml", "<package>" + "<name " * 50_000),
        ("pnpm-lock.yaml", "a:\n  b" + ": {} " * 50_000 + "x\n"),
        ("requirements.txt", "a b" + "\t" * 50_000 + "x\n" + "a " * 5_000 + "=\n"),
        ("requirements.txt", "https://x.io/" + "-1" * 50_000 + "\n"),
        ("setup.py", "setup(install_requires=['a" + " " * 50_000 + "%s' % v])\n"),
    ],
)
def test_reading_takes_time_in_proportion_to_the_text(path: str, text: str) -> None:
    started = time.process_time()
    parse({path: text})
    assert time.process_time() - started < 2


def test_linked_packages_of_a_lockfile_are_local() -> None:
    lock = '{"packages": {"node_modules/wanted": {"resolved": "packages/x", "link": true}}}'
    (declaration,) = parse({"package-lock.json": lock}).declarations
    assert (declaration.kind, declaration.spec) == (SourceKind.LOCAL, "packages/x")


def test_trees_can_share_what_their_lockfiles_say() -> None:
    lock = b'[[package]]\nname = "wanted"\nversion = "1"\n'
    files = {"uv.lock": lock, "a/uv.lock": lock, "b/uv.lock": b"["}
    alone = parse(files)
    locks: LockCache = {}
    for _ in range(2):
        shared = parse_manifests(files, files.get, locks=locks)
        assert (shared.declarations, shared.problems) == (alone.declarations, alone.problems)
    changed = {**files, "uv.lock": lock.replace(b"wanted", b"other")}
    assert {d.name for d in parse_manifests(changed, changed.get, locks=locks).declarations} == {
        "wanted",
        "other",
    }
