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
