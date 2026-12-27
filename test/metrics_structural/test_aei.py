from __future__ import annotations

import pytest

from caliper.core import scoring
from caliper.schema.v1_1 import MetricStatus

from .conftest import Change, of, run

CONTRACT = """
    version: 1
    layers:
      - {name: api, paths: ["app/api/**"], may_import: [service]}
      - {name: service, paths: ["app/service/**"], may_import: [db]}
      - {name: db, paths: ["app/db/**"], may_import: []}
      - {name: domain, paths: ["app/domain/**"], may_import: [], severity: block}
    forbidden:
      - name: framework-free-domain
        from: ["app/domain/**"]
        external: [fastapi, subprocess]
        severity: block
        message: Domain code stays free of frameworks.
      - name: api-not-to-models
        from: ["app/api/**"]
        to: ["app/db/models.py"]
    scope:
      always_allowed: ["docs/**"]
"""

BASE = {
    "caliper.arch.yaml": CONTRACT,
    "app/__init__.py": "",
    "app/api/__init__.py": "",
    "app/api/views.py": "from app.service import users\n",
    "app/service/__init__.py": "",
    "app/service/users.py": "from app.db import session\n",
    "app/db/__init__.py": "",
    "app/db/session.py": "def connect():\n    return 1\n",
    "app/db/models.py": "class User:\n    pass\n",
    "app/domain/__init__.py": "",
    "app/domain/user.py": "NAME = 'user'\n",
}
# An api module that already reaches into the database layer.
DIRTY = {**BASE, "app/api/views.py": "from app.db import session\n\nA = 1\n"}


def test_new_layer_violation(change: Change) -> None:
    head = {"app/api/views.py": "from app.service import users\nfrom app.db import session\n"}
    result = run(change(BASE, head), "AEI")
    [finding] = result.findings
    assert (finding.rule_id, finding.severity) == ("AEI-001", "review")
    assert (finding.path, finding.start_line) == ("app/api/views.py", 2)
    assert finding.symbol == "app/db/session.py"
    assert finding.evidence["snippet"] == "from app.db import session"
    assert finding.evidence["rules"] == ["layer:api->db"]
    assert result.values["layer_violations"] == 1
    assert result.score == scoring.score_aei(1, 0, 0)


@pytest.mark.parametrize(
    "source",
    [
        "from app.db import session\n",
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from app.db import session\n",
        "def f():\n    from app.db import session\n    return session\n",
        "try:\n    from app.db import session\nexcept ImportError:\n    session = None\n",
    ],
    ids=["plain", "type-only", "deferred", "optional"],
)
def test_every_kind_of_import_counts_for_layers(change: Change, source: str) -> None:
    result = run(change(BASE, {"app/api/new.py": source}), "AEI")
    assert [f.rule_id for f in result.findings] == ["AEI-001"]


def test_block_layer(change: Change) -> None:
    result = run(change(BASE, {"app/domain/user.py": "from app.db import session\n"}), "AEI")
    assert [(f.rule_id, f.severity) for f in result.findings] == [("ARCH-001", "block")]


@pytest.mark.parametrize("name", ["fastapi", "subprocess"])
def test_forbidden_external_import(change: Change, name: str) -> None:
    result = run(change(BASE, {"app/domain/user.py": f"import {name}\n"}), "AEI")
    [finding] = result.findings
    assert (finding.rule_id, finding.symbol) == ("ARCH-001", f"external:{name}")
    assert finding.message.startswith("Domain code stays free of frameworks.")
    assert result.values["forbidden_imports"] == 1


@pytest.mark.parametrize("specifier", ["node:child_process", "child_process", "node:fs/promises"])
def test_forbidden_node_builtin(change: Change, specifier: str) -> None:
    contract = """
        version: 1
        forbidden:
          - {name: pure, from: ["domain/**"], external: [child_process, fs]}
    """
    base = {"caliper.arch.yaml": contract, "domain/a.ts": "export const a = 1;\n"}
    head = {"domain/a.ts": f'import * as x from "{specifier}";\nexport const a = x;\n'}
    assert [f.rule_id for f in run(change(base, head), "AEI").findings] == ["AEI-001"]


def test_two_rules_on_one_pair_are_one_violation(change: Change) -> None:
    result = run(change(BASE, {"app/api/new.py": "from app.db import models\n"}), "AEI")
    [finding] = result.findings
    assert finding.evidence["rules"] == ["forbidden:api-not-to-models", "layer:api->db"]
    assert result.values["layer_violations"] == 1


def test_old_violation_on_an_unchanged_line_is_quiet(change: Change) -> None:
    head = {"app/api/views.py": "from app.db import session\n\nA = 2\nB = 3\n"}
    result = run(change(DIRTY, head), "AEI")
    assert not result.findings
    assert result.score == 5.0


def test_old_violation_stays_quiet_when_the_line_is_reworded(change: Change) -> None:
    head = {"app/api/views.py": "from app.db import session as db_session\n\nA = 1\n"}
    assert not run(change(DIRTY, head), "AEI").findings


def test_renaming_the_importer_is_not_a_new_violation(change: Change) -> None:
    ctx = change(DIRTY, {"app/api/views.py": None, "app/api/pages.py": DIRTY["app/api/views.py"]})
    assert ctx.changes["app/api/pages.py"].status == "renamed"
    assert not run(ctx, "AEI").findings


def test_splitting_the_target_of_an_untouched_import_is_not_new(change: Change) -> None:
    head = {
        "app/db/session.py": None,
        "app/db/session/__init__.py": "from app.db.session.core import connect\n",
        "app/db/session/core.py": "def connect():\n    return 1\n",
    }
    assert not run(change(DIRTY, head), "AEI").findings


def test_moving_a_file_into_a_stricter_layer_is_new(change: Change) -> None:
    source = "from app.db import session\n\nA = 1\nB = 2\nC = 3\n"
    base = {**BASE, "app/service/load.py": source}
    ctx = change(base, {"app/service/load.py": None, "app/domain/load.py": source})
    assert [f.rule_id for f in run(ctx, "AEI").findings] == ["ARCH-001"]


def test_typescript_layers_through_a_path_alias(change: Change) -> None:
    contract = """
        version: 1
        layers:
          - {name: ui, paths: ["src/ui/**"], may_import: []}
          - {name: data, paths: ["src/data/**"], may_import: []}
    """
    base = {
        "caliper.arch.yaml": contract,
        "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./src/*"]}}}\n',
        "src/data/db.ts": "export const db = 1;\n",
        "src/ui/page.ts": "export const page = 1;\n",
    }
    head = {"src/ui/page.ts": 'import type { db } from "@/data/db";\nexport const page = 1;\n'}
    [finding] = run(change(base, head), "AEI").findings
    assert (finding.rule_id, finding.symbol) == ("AEI-001", "src/data/db.ts")


def test_new_cycles_are_counted_but_left_to_mcd(change: Change) -> None:
    head = {
        "app/db/session.py": "from app.db import models\n",
        "app/db/models.py": "from app.db import session\n",
    }
    ctx = change(BASE, head)
    result = run(ctx, "AEI")
    assert not result.findings
    assert result.values["new_cycles"] == 1
    assert result.score == scoring.score_aei(0, 1, 0)
    assert of(run(ctx, "MCD"), "MCD-001")


def test_unscoped_files_from_the_declared_scope(change: Change) -> None:
    head = {
        "app/api/views.py": "from app.service import users\nX = 1\n",
        "app/db/session.py": "X = 1\n",
        "docs/notes.md": "allowed everywhere\n",
        "setup.cfg": "x\n",
    }
    result = run(change(BASE, head, declared=("app/api",)), "AEI")
    assert [(f.rule_id, f.path) for f in result.findings] == [
        ("AEI-002", "app/db/session.py"),
        ("AEI-002", "setup.cfg"),
    ]
    assert result.values["unscoped_files"] == 2
    assert result.score == scoring.score_aei(0, 0, 2)


def test_no_declared_scope_is_noted(change: Change) -> None:
    result = run(change(BASE, {"setup.cfg": "x\n"}), "AEI")
    assert result.values["unscoped_files"] == 0
    assert "NO_DECLARED_SCOPE" in [n.code for n in result.notes]


def test_more_files_never_dilute_a_violation(change: Change) -> None:
    bad = {"app/api/new.py": "from app.db import session\n"}
    padding = {f"app/service/pad{n}.py": "x = 1\n" for n in range(30)}
    alone = run(change(BASE, bad), "AEI")
    padded = run(change(BASE, {**bad, **padding}), "AEI")
    assert alone.score == padded.score == scoring.score_aei(1, 0, 0)


def test_files_outside_every_layer_are_noted(change: Change) -> None:
    result = run(change(BASE, {"tools/gen.py": "from app.db import session\n"}), "AEI")
    assert not result.findings
    assert result.values["unlayered_files"] == 1
    assert "UNLAYERED_FILES" in [n.code for n in result.notes]


def test_without_a_contract(change: Change) -> None:
    result = run(change({"a.py": "x = 1\n"}, {"b.py": "import a\n"}), "AEI")
    assert result.status is MetricStatus.OK
    assert (result.values["layer_violations"], result.score) == (0, 5.0)
    assert "NO_CONTRACT" in [n.code for n in result.notes]


def test_change_without_any_source(change: Change) -> None:
    result = run(change({"README.md": "a\n"}, {"README.md": "b\n"}, declared=("src",)), "AEI")
    assert (result.status, result.values["unscoped_files"]) == (MetricStatus.OK, 1)


def test_full_scan_does_not_run_it(full) -> None:
    assert run(full({"a.py": "x = 1\n"}), "AEI").status is MetricStatus.NOT_RUN


def test_a_library_is_not_a_test_fixture_of_the_same_name(change: Change) -> None:
    contract = """
        version: 1
        layers: []
        forbidden:
          - {name: no-tests, from: ["src/**"], to: ["tests/**"], severity: block}
    """
    base = {
        "caliper.arch.yaml": contract,
        "src/svc/__init__.py": "",
        "src/svc/s.py": "A = 1\n",
        "tests/fixtures/pkg/__init__.py": "",
        "tests/fixtures/json.py": "",
        "tests/helpers.py": "",
    }
    result = run(change(base, {"src/svc/s.py": "import json\nA = 1\n"}), "AEI")
    assert not result.findings
    head = {"src/svc/s.py": "import json\nfrom tests.helpers import A\n"}
    [finding] = run(change(base, head), "AEI").findings
    assert (finding.rule_id, finding.symbol) == ("ARCH-001", "tests/helpers.py")


NESTED = {
    "caliper.arch.yaml": """
        version: 1
        layers:
          - {name: domain, paths: ["backend/app/domain/**"], may_import: [], severity: block}
          - {name: infra, paths: ["backend/app/infra/**"], may_import: [domain]}
        forbidden:
          - {name: no-lib, from: ["backend/app/domain/**"], external: [boto3], severity: block}
    """,
    "backend/app/domain/a.py": "from app.infra.db import y\n",
    "backend/app/infra/db.py": "y = 1\n",
}


@pytest.mark.parametrize(
    "head",
    [
        {"backend/app/__init__.py": ""},
        {"backend/pyproject.toml": "[project]\nname = 'b'\n"},
        {"backend/app/domain/a.py": "from app.infra.db import y\n\nA = 1\n"},
        # The target is the same file under another name.
        {"backend/app/infra/db.py": None, "backend/app/infra/store.py": "y = 1\n",
         "backend/app/domain/a.py": "from app.infra.store import y\n"},
    ],
    ids=["init-added", "project-file-added", "importer-edited", "target-renamed"],
)  # fmt: skip
def test_an_old_import_is_not_new_however_it_resolves(change: Change, head) -> None:
    assert not run(change(NESTED, head), "AEI").findings


ALIASED = {
    "caliper.arch.yaml": """
        version: 1
        layers:
          - {name: domain, paths: ["src/domain/**"], may_import: [], severity: block}
          - {name: infra, paths: ["src/infra/**"], may_import: [domain]}
    """,
    "src/infra/db.ts": "export const db = 1;\n",
    "src/domain/m.ts": "import { db } from '@infra/db';\nexport const m = db;\n",
    "tsconfig.json": '{"compilerOptions": {}}',
}
TSCONFIG = '{"compilerOptions": {"paths": {"@infra/*": ["./src/infra/*"]}}}'


def test_a_new_path_alias_makes_no_old_import_new(change: Change) -> None:
    assert not run(change(ALIASED, {"tsconfig.json": TSCONFIG}), "AEI").findings
    head = {
        "tsconfig.json": TSCONFIG,
        "src/domain/n.ts": "import { db } from '@infra/db';\nexport const n = db;\n",
    }
    [finding] = run(change(ALIASED, head), "AEI").findings
    assert (finding.rule_id, finding.path) == ("ARCH-001", "src/domain/n.ts")


@pytest.mark.parametrize("prefix", ["backend/", "services/api/src/"])
def test_layers_hold_without_init_files(change: Change, prefix: str) -> None:
    files = {
        path.replace("backend/", prefix): (text or "").replace("backend/", prefix)
        for path, text in NESTED.items()
    }
    source = f"{prefix}app/domain/a.py"
    init = f"{prefix}app/__init__.py"
    base = {**files, source: "A = 1\n", init: ""}
    for extra in ({}, {init: None}):
        [finding] = run(change(base, {source: files[source], **extra}), "AEI").findings
        assert (finding.rule_id, finding.symbol) == ("ARCH-001", f"{prefix}app/infra/db.py")


def test_an_uncertain_import_into_a_layer_is_for_review(change: Change) -> None:
    source = "backend/app/domain/a.py"
    base = {**NESTED, source: "A = 1\n"}
    # The module does not exist, but whatever it is, it is in the layer.
    result = run(change(base, {source: "from app.infra.gone import y\n"}), "AEI")
    [finding] = result.findings
    assert (finding.rule_id, finding.severity) == ("AEI-001", "review")
    assert finding.symbol == "backend/app/infra/gone.py"
    assert "seems to import" in finding.message
    assert [n.code for n in result.notes if n.code == "UNRESOLVED_IMPORT"]
    # An old one is quiet, and so is one that breaks no rule.
    old = {**base, source: "from app.infra.gone import y\n"}
    assert not run(change(old, {source: old[source] + "A = 1\n"}), "AEI").findings
    result = run(change(base, {source: "from app.domain.gone import y\n"}), "AEI")
    assert not result.findings
    assert [n.code for n in result.notes if n.code == "UNRESOLVED_IMPORT"]


@pytest.mark.parametrize(
    "line",
    ["import app.db.session, app.db.queue\n", "import app.db.session; import app.db.queue\n"],
)
def test_a_new_violation_on_the_line_of_an_old_one(change: Change, line: str) -> None:
    base = {**BASE, "app/api/views.py": "import app.db.session\n", "app/db/queue.py": ""}
    [finding] = run(change(base, {"app/api/views.py": line}), "AEI").findings
    assert finding.symbol == "app/db/queue.py"


def test_an_import_moved_within_its_layer_is_not_new(change: Change) -> None:
    dirty = "from app.db.session import connect\n\n\ndef load():\n    return connect()\n"
    base = {**BASE, "app/api/views.py": dirty + "\n\nA = 1\n"}
    moved = {"app/api/views.py": "from app.api.loading import load\n\n\nA = 1\n"}
    assert not run(change(base, {**moved, "app/api/loading.py": dirty}), "AEI").findings
    # A copy is new, and one departure does not pay for two arrivals.
    [copy] = run(change(base, {"app/api/loading.py": dirty}), "AEI").findings
    assert copy.path == "app/api/loading.py"
    twice = {**moved, "app/api/loading.py": dirty, "app/api/other.py": dirty}
    assert len(run(change(base, twice), "AEI").findings) == 1


def test_an_import_moved_to_another_layer_is_new(change: Change) -> None:
    dirty = "from app.db.session import connect\n"
    base = {**BASE, "app/api/views.py": dirty}
    head = {"app/api/views.py": "A = 1\n", "app/domain/user.py": dirty}
    [finding] = run(change(base, head), "AEI").findings
    assert (finding.rule_id, finding.path) == ("ARCH-001", "app/domain/user.py")


def test_a_change_that_makes_a_configuration_unreadable_is_incomplete(change: Change) -> None:
    base = {**ALIASED, "tsconfig.json": TSCONFIG, "src/domain/m.ts": "export const m = 1;\n"}
    links = {f"c/{n}.json": f'{{"extends": "./{n + 1}.json"}}' for n in range(600)}
    head = {
        **links,
        "tsconfig.json": '{"extends": "./c/0.json"}',
        "src/domain/m.ts": "import 'x';\n",
    }
    result = run(change(base, head), "AEI")
    assert result.incomplete
    assert not run(change({**base, **links, "tsconfig.json": head["tsconfig.json"]},
                          {"src/domain/m.ts": "import 'x';\n"}), "AEI").incomplete  # fmt: skip


@pytest.mark.parametrize(
    ("source", "target"),
    [
        ("#!/usr/bin/env python3\nfrom app.db.session import connect\n", "app/db/session.py"),
        ("#!/usr/bin/env node\nrequire('../app/db/pool');\n", "app/db/pool.js"),
    ],
    ids=["python", "node"],
)
def test_a_script_without_an_extension_obeys_the_layers(
    change: Change, source: str, target: str
) -> None:
    contract = """
        version: 1
        layers:
          - {name: bin, paths: ["bin/**"], may_import: [], severity: block}
          - {name: db, paths: ["app/db/**"], may_import: []}
    """
    base = {**BASE, "caliper.arch.yaml": contract, "app/db/pool.js": "exports.x = 1;\n"}
    [finding] = run(change(base, {"bin/serve": source}), "AEI").findings
    assert (finding.rule_id, finding.path, finding.start_line) == ("ARCH-001", "bin/serve", 2)
    assert finding.symbol == target
    assert not run(
        change({**base, "bin/serve": source}, {"bin/serve": source + "\n"}), "AEI"
    ).findings


def test_a_new_target_brings_an_old_import_to_life(change: Change) -> None:
    source = "backend/app/domain/a.py"
    base = {**NESTED, source: "from app.infra.cache import get\n"}
    head = {"backend/app/infra/cache.py": "def get():\n    return 1\n"}
    [finding] = run(change(base, head), "AEI").findings
    assert (finding.rule_id, finding.path) == ("ARCH-001", source)


@pytest.mark.parametrize(
    "source",
    [
        'import importlib as il\nil.import_module("app.db.session")\n',
        'from importlib import import_module as im\nim("fastapi")\n',
    ],
)
def test_indirect_dynamic_import_triggers_block(change: Change, source: str) -> None:
    result = run(change(BASE, {"app/domain/user.py": source}), "AEI")
    assert [(f.rule_id, f.severity) for f in result.findings] == [("ARCH-001", "block")]


def test_unrelated_alias_does_not_trigger_block(change: Change) -> None:
    source = 'import other as il\nil.import_module("app.db.session")\n'
    assert not run(change(BASE, {"app/domain/user.py": source}), "AEI").findings
