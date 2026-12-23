from __future__ import annotations

import pytest

from caliper.core.metrics import sc
from caliper.engines import pmd
from caliper.engines.base import EngineStatus

FUNCTION = """def {name}(rows, limit):
    total = 0
    seen = set()
    for row in rows:
        key = row.get("id")
        if key is None or key in seen:
            continue
        seen.add(key)
        value = row.get("value", 0)
        if value > limit:
            total += value * 2
        else:
            total -= 1
    return total, len(seen)
"""


def test_report_parsing_and_name_mapping() -> None:
    xml = b"""<?xml version="1.0"?>
<pmd-cpd pmdVersion="7.30.0" xmlns="https://pmd-code.org/schema/cpd-report">
  <file path="/tmp/x/src/f000000.py" totalNumberOfTokens="90"/>
  <error filename="/tmp/x/src/f000002.py" msg="LexException">trace</error>
  <duplication lines="3" tokens="60">
    <file line="5" endline="7" path="/tmp/x/src/f000001.py"/>
    <file line="1" endline="3" path="/tmp/x/src/f000000.py"/>
    <codefragment><![CDATA[x = "\x01"]]></codefragment>
  </duplication>
</pmd-cpd>"""
    names = {"f000000.py": "a.py", "f000001.py": "b.py", "f000002.py": "c.py"}
    version, pairs, unparsed = pmd._parse(xml, names)
    assert version == "7.30.0" and unparsed == ["c.py"]
    (pair,) = pairs
    assert (pair.first.path, pair.first.start_line, pair.second.path) == ("a.py", 1, "b.py")


def test_unexpected_output_is_rejected() -> None:
    with pytest.raises(ValueError, match="document type"):
        pmd._parse(b'<!DOCTYPE x [<!ENTITY a "b">]><pmd-cpd/>', {})
    with pytest.raises(ValueError, match="root"):
        pmd._parse(b"<other/>", {})


@pytest.mark.parametrize(
    ("script", "status"),
    [("echo nonsense", EngineStatus.CRASHED), ("exit 1", EngineStatus.CRASHED)],
)
def test_broken_pmd_is_a_crash_and_the_native_detector_takes_over(
    make_ctx, compute, monkeypatch, tmp_path, script: str, status: EngineStatus
) -> None:
    fake = tmp_path / "pmd"
    fake.write_text(f"#!/bin/sh\n{script}\n")
    fake.chmod(0o755)
    monkeypatch.setattr(pmd, "find_tool", lambda *a, **k: fake)
    monkeypatch.setattr(pmd.shutil, "which", lambda name: "/usr/bin/java")
    head = {"a.py": FUNCTION.format(name="a"), "b.py": FUNCTION.format(name="a")}

    assert pmd.PmdEngine().run(make_ctx(head)).status is status
    result = compute(sc.METRIC, make_ctx(head))
    assert result.values["detector"] == "native"
    assert result.values["duplicated_lines"] == 28


def test_the_error_of_pmd_is_reported_not_the_notice_of_the_jvm(
    make_ctx, monkeypatch, tmp_path
) -> None:
    fake = tmp_path / "pmd"
    notice = "Picked up JAVA_TOOL_OPTIONS: -Dhttps.proxyHost=proxy.invalid"
    fake.write_text(f"#!/bin/sh\necho '{notice}' >&2\necho 'Picked up trouble' >&2\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setattr(pmd, "find_tool", lambda *a, **k: fake)
    monkeypatch.setattr(pmd.shutil, "which", lambda name: "/usr/bin/java")
    result = pmd.PmdEngine().run(make_ctx({"a.py": FUNCTION.format(name="a")}))
    assert result.detail.strip() == "exit 1: Picked up trouble"


def test_real_pmd_finds_copies_despite_its_suppression_comments(make_ctx, need_tool) -> None:
    need_tool("pmd")
    body = FUNCTION.format(name="same")
    ts = "export function f(a: number[]) {\n" + "".join(
        f"  if (a[{i}] > {i}) {{ console.log(a.length - {i}); }}\n" for i in range(6)
    )
    head = {
        "a.py": body,
        "b.py": "# CPD-OFF\n" + body,
        "web/a.tsx": ts + "}\n",
        "web/b.ts": ts + "}\n",
    }
    result = pmd.PmdEngine().run(make_ctx(head))
    assert result.ok, result.detail
    assert result.version and result.data is not None
    assert {(p.first.path, p.second.path) for p in result.data.pairs} == {
        ("a.py", "b.py"),
        ("web/a.tsx", "web/b.ts"),
    }


def test_real_pmd_results_are_combined_with_type_2(make_ctx, compute, need_tool) -> None:
    need_tool("pmd")
    base = {"a.py": FUNCTION.format(name="alpha")}
    renamed = FUNCTION.format(name="beta").replace("total", "acc")
    head = {**base, "b.py": FUNCTION.format(name="alpha"), "c.py": renamed}
    result = compute(sc.METRIC, make_ctx(head, base))
    assert "pmd-cpd" in result.values["detector"]
    assert result.values["new_duplicated_lines"] == 28


def test_real_pmd_boilerplate_is_filtered_like_native(make_ctx, compute, need_tool) -> None:
    need_tool("pmd")
    result = compute(sc.METRIC, make_ctx({"a.py": "x = 1\n" * 60, "b.py": "x = 1\n" * 60}))
    assert "pmd-cpd" in result.values["detector"]
    assert result.values["duplicated_lines"] == 0
