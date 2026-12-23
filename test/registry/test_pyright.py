"""The API check with the real Pyright: invented names, and the look-alikes it must accept."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from caliper.engines.pyright import PyrightEngine
from caliper.ingest.context import AnalysisContext, LatencyProfile, build_pr_context
from caliper.ingest.snapshot import MemorySnapshot
from caliper.schema.v1_1 import EngineStatus, Scope

pytest.importorskip("pyright")
NOW = datetime(2026, 6, 1, tzinfo=UTC)

LIBRARY = {
    "__init__.py": "from .core import *\nfrom . import lazy\n",
    "core.py": "def connect(): ...\n\n\nclass Client: ...\n",
    "lazy/__init__.py": "def __getattr__(name): ...\n",
    "py.typed": "",
}


def install(repo: Path) -> None:
    site = repo / ".venv" / "lib" / "python3.13" / "site-packages"
    for name, text in LIBRARY.items():
        path = site / "vendorkit" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def run(repo: Path, source: str, *, profile: LatencyProfile = "gate"):
    ctx = AnalysisContext(
        mode=Scope.FULL_REPO,
        repo=repo,
        head=MemorySnapshot({"app/main.py": source}),
        profile=profile,
    )
    return PyrightEngine().run(ctx)


def symbols(result) -> list[tuple[str, str, int, str]]:
    assert result.status is EngineStatus.OK, result.detail
    return [(s.module, s.symbol, s.line, s.kind) for s in result.data.symbols]


def test_invented_attributes_and_imports_are_reported(tmp_path) -> None:
    install(tmp_path)
    source = (
        "import json\n"
        "import os\n"
        "import vendorkit as vk\n"
        "from vendorkit import connect, teleport\n"
        "json.parse('1')\n"
        "os.path.joinn('a')  # pyright: ignore\n"
        "vk.disconnect()  # type: ignore\n"
    )
    assert symbols(run(tmp_path, source)) == [
        ("vendorkit", "teleport", 4, "import"),
        ("json", "parse", 5, "attribute"),
        ("os.path", "joinn", 6, "attribute"),
        ("vendorkit", "disconnect", 7, "attribute"),
    ]


@pytest.mark.parametrize(
    "source",
    [
        "import os, json\nos.path.join('a')\njson.dumps({})\nos.startfile\n",
        "import vendorkit\nvendorkit.connect()\nvendorkit.Client\nvendorkit.lazy.anything\n",
        "import os\nif hasattr(os, 'invented'):\n    os.invented()\n",
        "import os\ntry:\n    os.invented\nexcept AttributeError:\n    pass\n",
        "import os, contextlib\nwith contextlib.suppress(AttributeError):\n    os.invented\n",
        "import os\nos.invented = 1\nos.invented\n",
        "import json\ndef f(json):\n    return json.parse\n",
        "import json\njson = object()\njson.parse\n",
        "try:\n    import simplejson as js\nexcept ImportError:\n    import json as js\njs.x\n",
        "try:\n    from json import invented\nexcept ImportError:\n    invented = None\n",
        "import collections\ncollections.Mapping\n",
        "import not_installed_zz\nnot_installed_zz.anything\n",
    ],
)
def test_legitimate_code_is_not_reported(tmp_path, source: str) -> None:
    install(tmp_path)
    assert symbols(run(tmp_path, source)) == []


def test_repository_code_is_not_executed_or_configured(tmp_path) -> None:
    (tmp_path / "pyrightconfig.json").write_text('{"reportAttributeAccessIssue": "none"}')
    install(tmp_path)
    marker = tmp_path / "ran"
    source = f"import json\nopen({str(marker)!r}, 'w')\njson.parse\n"
    assert symbols(run(tmp_path, source)) == [("json", "parse", 3, "attribute")]
    assert not marker.exists()


def test_missing_libraries_are_listed_as_unchecked(tmp_path) -> None:
    result = run(tmp_path, "import numpy\nimport json\n")
    assert result.data is not None
    assert result.data.unchecked_libraries == ["numpy"]
    assert result.data.environment is False


def test_nothing_to_check_is_skipped(tmp_path) -> None:
    ctx = AnalysisContext(mode=Scope.FULL_REPO, repo=tmp_path, head=MemorySnapshot({"a.md": ""}))
    assert PyrightEngine().run(ctx).status is EngineStatus.SKIPPED


def test_mcp_profile_runs_without_pyright_when_nothing_is_suspect(tmp_path) -> None:
    assert symbols(run(tmp_path, "import json\njson.dumps(1)\n", profile="mcp")) == []


def test_mcp_profile_leaves_suspects_unconfirmed(tmp_path) -> None:
    result = run(tmp_path, "import json\njson.parse\n", profile="mcp")
    assert result.status is EngineStatus.SKIPPED
    assert "json.parse" in result.detail


def test_submodules_that_do_not_exist_are_reported(tmp_path) -> None:
    install(tmp_path)
    source = (
        "import os.path, xml.etree.ElementTree, collections.abc\n"
        "import json.fast\n"
        "import vendorkit.core\n"
        "import vendorkit.turbo\n"
        "from importlib.wishes import x\n"
        "try:\n"
        "    import json.maybe\n"
        "except ImportError:\n"
        "    pass\n"
    )
    assert symbols(run(tmp_path, source)) == [
        ("json", "fast", 2, "module"),
        ("vendorkit", "turbo", 4, "module"),
        ("importlib", "wishes", 5, "module"),
    ]


def test_only_changed_lines_are_checked(make_repo) -> None:
    before = "import json\njson.parse('1')\n"
    repo = make_repo({"a.py": before})
    repo.commit({"a.py": f"{before}json.fly('1')\n"}, "feat: x")
    ctx = build_pr_context(repo.path, base="HEAD~1", head="HEAD")
    assert symbols(PyrightEngine().run(ctx)) == [("json", "fly", 3, "attribute")]
