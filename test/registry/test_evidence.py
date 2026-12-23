"""What a missing package becomes, depending on who explains it and since when.

What the change writes itself lowers BLOCK to REVIEW at most; what the base already had
keeps its effect inside the project it belongs to.
"""

from __future__ import annotations

import json
from typing import Any, cast

import pytest

from caliper.registry.bloom import BloomFilter
from caliper.registry.clients import NPM_REGISTRY, HttpResponse
from caliper.schema.v1_1 import MetricResult, MetricStatus
from test.registry.conftest import NOW

GHOST = "zz-ghost-lib"
LOCK_ELSEWHERE = (
    f'version = 1\n[[package]]\nname = "{GHOST}"\nversion = "1"\n'
    'source = { registry = "https://pkgs.example.org/simple" }\n'
)
PIP_CONF = "[global]\n{}-url = https://pkgs.example.org/simple\n"
Files = dict[str, str]


def package(name: str = "web", **fields: Any) -> str:
    return json.dumps({"name": name, **fields})


def needs(*names: str, spec: str = "^1.0.0", **fields: Any) -> str:
    return package(dependencies=dict.fromkeys(names, spec), **fields)


def rules(result: MetricResult, name: str = GHOST) -> set[str]:
    return {f.rule_id for f in result.findings if f.symbol == name}


def codes(result: MetricResult) -> set[str]:
    return {n.code for n in result.notes}


# -- evidence the change brings ----------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"uv.lock": LOCK_ELSEWHERE},
        {"requirements.txt": f"--extra-index-url https://pkgs.example.org/simple\n{GHOST}\n"},
        {"pip.conf": PIP_CONF.format("index")},
        {"tools/x/pyproject.toml": f'[project]\nname = "{GHOST}"\n'},
    ],
)
def test_new_python_evidence_asks_for_review(analyse, extra: Files) -> None:
    result = analyse({}, {"requirements.txt": f"{GHOST}\n", **extra})
    assert rules(result) == {"PHR-007"}


@pytest.mark.parametrize(
    "extra",
    [
        {"package-lock.json": json.dumps({"packages": {f"node_modules/{GHOST}": {
            "resolved": "packages/x", "link": True}}})},
        {"package-lock.json": json.dumps({"packages": {f"node_modules/{GHOST}": {
            "resolved": f"https://npm.example.org/{GHOST}/-/x-1.tgz"}}})},
        {".npmrc": "registry=https://npm.example.org/\n"},
        {"examples/x/package.json": package(GHOST)},
        {"package.json": needs(GHOST, spec="workspace:*")},
    ],
)  # fmt: skip
def test_new_npm_evidence_asks_for_review(analyse, extra: Files) -> None:
    result = analyse({}, {"package.json": needs(GHOST), **extra})
    assert rules(result) == {"PHR-007"}


@pytest.mark.parametrize(
    "extra",
    [
        {"examples/x/pip.conf": PIP_CONF.format("extra-index")},
        {"requirements.txt": f"--find-links ./wheels\n{GHOST}\n"},
        {"examples/x/pyproject.toml": f'[tool.uv.sources]\n{GHOST} = {{path = "."}}\n'},
        {"examples/x/uv.lock": LOCK_ELSEWHERE},
        {"constraints.txt": f"{GHOST}==1\n"},
    ],
)
def test_what_does_not_reach_the_manifest_explains_nothing(analyse, extra: Files) -> None:
    result = analyse({}, {"requirements.txt": f"{GHOST}\n", **extra})
    assert rules(result) == {"PHR-001"}


def test_a_requirement_list_for_conda(analyse, registry) -> None:
    conda = "python >=3.11\npycosat >=0.6.3\n"
    head = {"tests/requirements.txt": f"{conda}{GHOST} >=26\n"}
    assert rules(analyse({"tests/requirements.txt": conda}, head)) == {"PHR-006"}
    assert rules(analyse({}, head)) == {"PHR-007"}
    assert "PHR-001" not in rules(analyse({}, head), "python")
    beside = {"tests/requirements-ci.txt": f"{GHOST}\n", "requirements.txt": f"{GHOST}\n"}
    result = analyse({"tests/requirements.txt": conda}, beside)
    assert rules(result) == {"PHR-001"}
    del beside["requirements.txt"]
    assert rules(analyse({"tests/requirements.txt": conda}, beside)) == {"PHR-006"}


def test_a_constraint_does_not_declare_an_import(analyse) -> None:
    result = analyse({}, {"constraints.txt": f"{GHOST}==1\n", "a.py": "import zz_ghost_lib\n"})
    assert rules(result) == {"PHR-007"}


def test_production_use_of_test_data_is_judged(analyse) -> None:
    listed = {"tests/data/requirements.txt": f"{GHOST}\n"}
    assert rules(analyse({}, listed)) == {"PHR-006"}
    assert rules(
        analyse({}, {**listed, "requirements.txt": "-r tests/data/requirements.txt\n"})
    ) == {"PHR-001"}


def test_installing_what_was_test_data_is_new_once(analyse) -> None:
    base = {"tests/data/requirements.txt": f"{GHOST}\n"}
    use = {"requirements.txt": "-r tests/data/requirements.txt\n"}
    assert rules(analyse(base, use)) == {"PHR-001"}
    assert (
        analyse({**base, **use}, {"tests/data/requirements.txt": f"{GHOST}\nsix\n"}).findings == []
    )


def test_webpack_style_test_cases_only_warn(analyse) -> None:
    result = analyse({}, {"test/configCases/a/b/package.json": needs(GHOST)})
    assert rules(result) == {"PHR-006"}


# -- evidence the base already had -------------------------------------------


def test_a_link_to_the_public_registry_is_no_link(analyse) -> None:
    entry = {"resolved": f"https://registry.npmjs.org/{GHOST}/-/{GHOST}-1.0.0.tgz", "link": True}
    lock = json.dumps({"packages": {f"node_modules/{GHOST}": entry}})
    result = analyse({}, {"package.json": needs(GHOST), "package-lock.json": lock})
    assert rules(result) == {"PHR-001"}


@pytest.mark.parametrize("earlier", ["constraints.txt", "tests/data/requirements.txt"])
def test_a_name_cannot_be_prepared_in_a_place_that_installs_nothing(analyse, earlier) -> None:
    result = analyse({earlier: f"{GHOST}\n"}, {"requirements.txt": f"{GHOST}\n"})
    assert rules(result) == {"PHR-001"}


def test_an_index_of_the_base_counts_in_its_own_project(analyse) -> None:
    base = {"a/pip.conf": PIP_CONF.format("extra-index"), "a/requirements.txt": "six\n"}
    head = {"a/requirements.txt": f"six\n{GHOST}\n"}
    assert rules(analyse(base, head)) == {"PHR-006"}
    assert rules(analyse(base, {"b/requirements.txt": f"{GHOST}\n"})) == {"PHR-001"}


def test_names_are_not_sent_past_an_index_that_replaces_the_public_one(analyse, registry) -> None:
    for base, head in (
        ({"pip.conf": PIP_CONF.format("index")}, {"requirements.txt": f"{GHOST}\n"}),
        ({".npmrc": "registry=https://npm.example.org/\n"}, {"package.json": needs(GHOST)}),
        ({"pip.conf": PIP_CONF.format("index")}, {"a.py": "import zz_ghost_lib\n"}),
    ):
        result = analyse(base, head)
        assert not any("ghost" in url for url in registry.requested)
        assert result.status is MetricStatus.OK
        assert "PACKAGE_NOT_VERIFIED" in codes(result)


@pytest.mark.parametrize(
    ("definition", "members"),
    [
        ("package.json", package(workspaces=["packages/*"])),
        ("package.json", package(workspaces={"packages": ["packages/**"]})),
        ("pnpm-workspace.yaml", "packages: ['packages/*', '!packages/z*']\n"),
        ("lerna.json", '{"packages": ["packages/*"]}'),
    ],
)
def test_workspace_members_are_local(analyse, registry, definition: str, members: str) -> None:
    head = {
        "packages/b/package.json": package(GHOST),
        "packages/a/package.json": needs(GHOST),
    }
    result = analyse({definition: members}, head)
    assert result.findings == []
    assert not any(GHOST in url for url in registry.requested)
    message = next(n.message for n in result.notes if n.code == "NOT_VERIFIED_SOURCES")
    assert GHOST in message


def test_only_members_of_the_workspace_are_local(analyse) -> None:
    base = {"package.json": package(workspaces=["packages/*", "!packages/x"])}
    for outside in ("tools/x", "packages/x", "packages/deep/x"):
        head = {
            f"{outside}/package.json": package(GHOST),
            "packages/a/package.json": needs(GHOST),
        }
        assert rules(analyse(base, head)) == {"PHR-007"}, outside


def test_workspaces_may_be_nested_and_name_their_root(analyse) -> None:
    base = {
        "package.json": package("@acme-zz/monorepo", workspaces=["packages/*"]),
        "packages/lib/package.json": package("lib-zz"),
        "packages/e2e/package.json": package("e2e", workspaces=["core"]),
    }
    head = {
        "packages/e2e/core/package.json": needs("@acme-zz/monorepo", "lib-zz", spec="workspace:^")
    }
    assert analyse(base, head).findings == []


def test_an_unchanged_declaration_is_not_judged_again(analyse) -> None:
    text = json.dumps({"dependencies": {GHOST: "workspace:*"}}, indent=1)
    assert rules(analyse({}, {"package.json": text})) == {"PHR-007"}
    assert analyse({"package.json": text}, {"package.json": text + "\n"}).findings == []


def test_paths_must_lead_to_something_in_the_repository(analyse) -> None:
    lib = {"libs/ghost/pyproject.toml": f'[project]\nname = "{GHOST}"\n'}
    source = (
        f'[project]\ndependencies = ["{GHOST}"]\n[tool.uv.sources]\n{GHOST} = {{path = "%s"}}\n'
    )
    assert analyse(lib, {"pyproject.toml": source % "libs/ghost"}).findings == []
    assert rules(analyse({}, {"pyproject.toml": source % "libs/nothing"})) == {"PHR-007"}
    assert rules(analyse({}, {"pyproject.toml": source % "../ghost"})) == {"PHR-007"}


# -- npm scopes --------------------------------------------------------------


class Scopes:
    """The fake registry with an answer for one scope that exists."""

    def __init__(self, registry, *existing: str) -> None:
        self.registry, self.existing = registry, existing
        self.requested = registry.requested

    def __call__(self, url, headers, timeout, max_bytes):
        if url.startswith(NPM_REGISTRY + "-/org/"):
            if url.split("/")[-2] in self.existing:
                return HttpResponse(200, b"{}")
            return HttpResponse(404, b'{"error":"Scope not found"}')
        return self.registry(url, headers, timeout, max_bytes)


def test_a_lock_entry_explains_only_scopes_that_exist(make_repo, registry, tmp_path) -> None:
    from caliper.core.metrics.phr import METRIC
    from caliper.ingest.context import build_pr_context
    from test.registry.conftest import configure, hub_for

    names = ["@real-org/private", "@zz-nobody/private"]
    lock = {"packages": {f"node_modules/{n}": {"version": "1.0.0"} for n in names}}
    repo = make_repo({"README.md": "x\n"})
    repo.commit({"package.json": needs(*names), "package-lock.json": json.dumps(lock)}, "feat: x")
    ctx = configure(build_pr_context(repo.path, base="HEAD~1", head="HEAD"), tmp_path / "cache")
    result = METRIC.compute(ctx, hub_for(ctx, cast(Any, Scopes(registry, "real-org"))))
    assert rules(result, names[0]) == {"PHR-007"}
    assert rules(result, names[1]) == {"PHR-001"}


def test_a_scope_is_the_repositorys_own_only_if_it_was_before(analyse) -> None:
    ghost = "@acme-zz/ghost"
    head = {"package.json": needs(ghost, name="@acme-zz/web")}
    head = {"package.json": json.dumps({"name": "@acme-zz/web", "dependencies": {ghost: "1"}})}
    assert rules(analyse({"package.json": package("web")}, head), ghost) == {"PHR-007"}
    assert rules(analyse({"package.json": package("@acme-zz/web")}, head), ghost) == {"PHR-006"}


# -- what could not be read --------------------------------------------------


@pytest.mark.parametrize(
    ("path", "text", "code"),
    [
        ("package.json", '{"dependencies": {,}}', "PARSE_ERROR"),
        ("uv.lock", "[[package]\n", "PARSE_ERROR"),
        ("setup.py", "print 'x'\n", "PARSE_ERROR"),
        ("requirements.txt", "six\n???\n", "PARSE_ERROR"),
        ("requirements.txt", "six\n" + "#" * 5_000_001, "ENGINE_FAILURE"),
    ],
)
def test_a_manifest_made_unreadable_is_incomplete(analyse, path, text, code) -> None:
    result = analyse({}, {path: text})
    assert result.status is MetricStatus.INCOMPLETE
    assert result.score is None
    assert [(c.code, c.criticality.value) for c in result.incomplete] == [(code, "security")]
    assert path in result.incomplete[0].detail


def test_an_old_unreadable_manifest_is_a_note(analyse, registry) -> None:
    registry.add_npm("left-pad")
    base = {"old/package.json": "{,}", "requirements.txt": "six\n???\n"}
    result = analyse(
        base, {"package.json": needs("left-pad"), "requirements.txt": "six\n???\nsix\n"}
    )
    assert result.status is MetricStatus.OK
    notes = {(n.path, n.message) for n in result.notes if n.code == "MANIFEST_NOT_READ"}
    assert {path for path, _ in notes} == {"old/package.json", "requirements.txt"}
    # Editing it without repairing it is another matter.
    assert analyse(base, {"old/package.json": "{,,}"}).status is MetricStatus.INCOMPLETE


def test_unreadable_test_data_is_a_note(analyse) -> None:
    result = analyse({}, {"tests/fixtures/broken/package.json": "{,}"})
    assert (result.status, codes(result)) == (MetricStatus.OK, {"MANIFEST_NOT_READ"})


def test_a_linked_manifest_is_read_through_the_link(make_repo, registry, tmp_path) -> None:
    from caliper.core.metrics.phr import METRIC
    from caliper.ingest.context import build_pr_context
    from test.registry.conftest import configure, hub_for

    for target, expected in (("deps.lst", "PHR-001"), ("../outside.txt", None)):
        repo = make_repo({"README.md": "x\n"}, name=f"link-{expected}")
        (repo.path / "requirements.txt").symlink_to(target)
        repo.commit({"deps.lst": f"{GHOST}\n"}, "feat: link")
        ctx = configure(build_pr_context(repo.path, base="HEAD~1", head="HEAD"), tmp_path / "c")
        result = METRIC.compute(ctx, hub_for(ctx, registry))
        if expected:
            assert rules(result) == {expected}
        else:
            assert result.status is MetricStatus.INCOMPLETE


def test_a_new_remote_include_needs_review(analyse) -> None:
    line = "-r https://example.org/reqs.txt\n"
    result = analyse({}, {"requirements.txt": line})
    (finding,) = result.findings
    assert (finding.rule_id, finding.path, finding.start_line) == ("PHR-007", "requirements.txt", 1)
    later = analyse({"requirements.txt": line}, {"requirements.txt": line + "six\n"})
    assert later.findings == []
    assert "INCLUDE_NOT_FOLLOWED" in codes(later)


def test_an_included_file_is_judged_even_if_only_it_changes(analyse) -> None:
    base = {"requirements.txt": "-r deps/prod.lst\n", "deps/prod.lst": "six\n"}
    result = analyse(base, {"deps/prod.lst": f"six\n{GHOST}\n"})
    assert rules(result) == {"PHR-001"}


@pytest.mark.parametrize(
    ("path", "text", "code"),
    [
        ("Cargo.toml", '[dependencies]\nserde = "1"\n', "DEPENDENCIES_NOT_VERIFIED"),
        ("go.mod", "module x\n", "DEPENDENCIES_NOT_VERIFIED"),
        ("Dockerfile", f"FROM x\nRUN pip install {GHOST}\n", "INSTALL_COMMAND_NOT_CHECKED"),
        (".github/workflows/ci.yml", f"  - run: npm i -g {GHOST}\n", "INSTALL_COMMAND_NOT_CHECKED"),
        ("tox.ini", "commands = pip install -r requirements.txt\n", None),
        ("tox.ini", f"deps = {GHOST}\n", "INSTALL_COMMAND_NOT_CHECKED"),
        ("tox.ini", f"deps =\n    {GHOST}>=1\n", "INSTALL_COMMAND_NOT_CHECKED"),
        ("environment.yml", "dependencies:\n  - hoomd\n", "FOREIGN_PACKAGES_NOT_VERIFIED"),
    ],
)
def test_what_no_lookup_covers_leaves_a_note(analyse, path, text, code) -> None:
    result = analyse({}, {path: text})
    assert codes(result) - {"NOT_APPLICABLE"} == ({code} if code else set())


# -- the offline index -------------------------------------------------------


def test_an_incomplete_index_does_not_prove_an_absence(analyse, tmp_path) -> None:
    built = BloomFilter.build(["react"], ecosystem="npm", snapshot=NOW)
    built.save(tmp_path / "cache" / "npm.bloom")
    result = analyse({}, {"package.json": needs("react", GHOST)}, live_lookup=False)
    (finding,) = result.findings
    assert (finding.rule_id, finding.symbol) == ("PHR-007", GHOST)
    assert "does not list every npm package" in finding.message


def test_a_committed_cache_directory_is_not_used(analyse) -> None:
    forged = BloomFilter.build([GHOST], ecosystem="pypi", snapshot=NOW, complete=True)
    listed = {"cache/pypi.txt": "x\n", "requirements.txt": f"{GHOST}\n"}
    assert GHOST in forged
    result = analyse({}, listed, cache_dir="cache")
    assert rules(result) == {"PHR-001"}
    assert "REGISTRY_CACHE_IGNORED" in codes(result)


# -- secrets -----------------------------------------------------------------


@pytest.mark.parametrize(
    "files",
    [
        {"requirements.txt": "--extra-index-url https://bob:{0}@pkgs.example.org/{0}/simple\n{1}\n"},
        {"requirements.txt": "-r https://bob:{0}@example.org/{0}/r.txt?token={0}\n{1}\n"},
        {"requirements.txt": "{1}\nother @ git+https://{0}@example.org/a/{0}\n???{0}\n"},
        {"pyproject.toml": '[project]\ndependencies = ["{1}", "x @@ https://{0}@example.org"]\n'
         '[[tool.uv.index]]\nurl = "https://bob:{0}@pkgs.example.org/{0}"\n'},
        {"pip.conf": "[global]\nindex-url = https://bob:{0}@pkgs.example.org/{0}/simple\n",
         "requirements.txt": "{1}\n"},
        {"uv.lock": '[[package]]\nname = "{1}"\nversion = "1"\n'
         'source = {{ registry = "https://bob:{0}@pkgs.example.org/{0}" }}\n',
         "requirements.txt": "{1}\n"},
        {".npmrc": "registry=https://bob:{0}@npm.example.org/{0}/\n//npm.example.org/:_authToken={0}\n",
         "package.json": '{{"dependencies": {{"{1}": "1"}}}}'},
        {"package.json": '{{"dependencies": {{"{1}": "1", "b": "https://bob:{0}@example.org/{0}.tgz"}}}}'},
    ],
)  # fmt: skip
def test_no_output_holds_a_credential(analyse, files: Files) -> None:
    secret = "tok" + "En4Zq9"
    result = analyse({}, {p: t.format(secret, GHOST) for p, t in files.items()})
    assert result.findings
    assert secret not in result.model_dump_json()
