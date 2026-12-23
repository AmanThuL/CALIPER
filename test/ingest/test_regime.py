from __future__ import annotations

import pytest

from caliper.ingest.context import build_pr_context

CODE = "".join(f"x{n} = {n}\n" for n in range(20))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("notes/web.txt", "web.py"),
        ("vendor/web.py", "web.py"),
        ("gen/web.py", "web.py"),
        ("tests/web.py", "web.py"),
        ("web.go", "web.py"),
        ("notes/run", "web.py"),
    ],
)
def test_code_the_gate_never_judged_arrives_as_new(make_repo, old: str, new: str) -> None:
    repo = make_repo({old: CODE, "caliper.policy.yaml": "extend_exclude: ['gen/**']\n"})
    repo.git("mv", old, new)
    ctx = build_pr_context(repo.path)
    change = ctx.changes[new]
    assert (change.status, change.old_path) == ("added", None)
    assert change.added_lines == set(range(1, 21))
    assert ctx.base_path(new) is None
    assert ctx.touches(new, 5, 5)
    gone = ctx.changes[old]
    assert (gone.status, gone.added_lines) == ("deleted", frozenset())
    assert gone.deleted_lines == set(range(1, 21))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("a.py", "pkg/a.py"),
        ("a.js", "a.ts"),
        ("tests/helpers.py", "tests/util/helpers.py"),
        ("a.py", "tests/a.py"),
        ("a.py", "a.txt"),
        ("notes/a.txt", "notes/b.txt"),
    ],
)
def test_other_renames_keep_their_history(make_repo, old: str, new: str) -> None:
    repo = make_repo({old: CODE})
    (repo.path / new).parent.mkdir(parents=True, exist_ok=True)
    repo.git("mv", old, new)
    ctx = build_pr_context(repo.path)
    assert list(ctx.changes) == [new]
    assert (ctx.changes[new].status, ctx.changes[new].old_path) == ("renamed", old)


def test_scripts_are_known_by_their_interpreter(make_repo) -> None:
    repo = make_repo(
        {"bin/late": CODE, "bin/kept": "#!/usr/bin/python3.12\n" + CODE, "LICENSE": "text\n"}
    )
    repo.write_all(
        {
            "bin/late": "#!/usr/bin/env python3\n" + CODE,
            "bin/kept": CODE + "y = 1\n",
            "bin/uv": "#!/usr/bin/env -S uv run --script\nx = 1\n",
            "bin/node": "#!/usr/local/bin/node\nlet x = 1;\n",
            "bin/sh": "#!/bin/sh\necho\n",
            "bin/perl": "#!/usr/bin/perl -w\n1;\n",
            "bin/data": "#! \n",
            "gui.pyw": "x = 1\n",
            "nb.ipynb": "{}",
            "fast.pyx": "x = 1\n",
            "LICENSE": "other text\n",
        }
    )
    ctx = build_pr_context(repo.path)
    assert ctx.analysed_files() == ["bin/kept", "bin/late", "bin/node", "bin/uv", "gui.pyw"]
    assert ctx.changes["bin/late"].status == "added", "it was not judged before"
    assert ctx.changes["bin/late"].added_lines == set(range(1, 22))
    assert ctx.changes["bin/kept"].status == "modified", "losing the line does not hide it"
    module = ctx.head_module("bin/uv")
    assert module is not None and module.sloc == 1
    coverage = ctx.coverage()
    assert coverage.languages == {"python": 4, "javascript": 1}
    assert coverage.unsupported_languages == {"bash": 1, "other": 3}
