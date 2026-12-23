"""PMD-CPD adapter, used when PMD is installed.

PMD ignores identifiers and literals only for some languages, not for Python or
TypeScript, so its matches are Type 1 and are combined with the native Type 2 pass.
It reads staged copies with its suppression markers neutralised.
"""

from __future__ import annotations

import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from caliper.engines.base import EngineResult, EngineStatus, find_tool, run_process
from caliper.engines.clones import ClonePair, Region
from caliper.engines.staging import ECMA, stage

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["PmdEngine", "PmdReport"]

_SUPPRESSIONS = ((b"CPD-OFF", b"CPD_OFF"),)
# PMD only tokenises a language's primary extension.
_LANGUAGES = {
    "python": ("python", ".py"),
    "typescript": ("typescript", ".ts"),
    "javascript": ("ecmascript", ".js"),
}
_EXTENSIONS = (".pyi", ".tsx", ".mts", ".cts", ".jsx", ".mjs", ".cjs", ".py", ".ts", ".js")
_INVALID_XML = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")
# The JVM announces options it takes from the environment, before any error of PMD.
_JVM_NOTICE = re.compile(r"^(?:NOTE: )?Picked up \w+:.*\n?", re.MULTILINE)
# 0: no duplication, 4: duplication found, 5: some file could not be tokenised.
_EXIT_CODES = (0, 4, 5)


@dataclass
class PmdReport:
    pairs: list[ClonePair] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)
    """Files PMD could not tokenise; only the native pass covers them."""


def _parse(output: bytes, names: dict[str, str]) -> tuple[str, list[ClonePair], list[str]]:
    # The report holds no DTD, so entity expansion attacks do not arise.
    if b"<!DOCTYPE" in output:
        raise ValueError("unexpected document type declaration")
    root = ET.fromstring(_INVALID_XML.sub(b" ", output))
    if not root.tag.endswith("pmd-cpd"):
        raise ValueError(f"unexpected root element {root.tag!r}")
    pairs, unparsed = [], []
    for element in root:
        kind = element.tag.rpartition("}")[2]
        if kind == "error":
            unparsed.append(names[Path(element.attrib["filename"]).name])
        elif kind == "duplication":
            regions = sorted(
                Region(
                    names[Path(child.attrib["path"]).name],
                    int(child.attrib["line"]),
                    int(child.attrib["endline"]),
                )
                for child in element
                if child.tag.endswith("}file") or child.tag == "file"
            )
            tokens = int(element.attrib["tokens"])
            pairs += [ClonePair(regions[0], other, tokens) for other in regions[1:]]
    return root.attrib.get("pmdVersion", ""), pairs, unparsed


class PmdEngine:
    name = "pmd"

    def run(self, ctx: AnalysisContext) -> EngineResult[PmdReport]:
        include = ctx.policy.includes_tests("SC")
        corpus = [
            p for p in ctx.all_source_files(tests=include) if ctx.language(p) in ("python", *ECMA)
        ]
        if ctx.profile == "mcp" or not corpus:
            return EngineResult(self.name, status=EngineStatus.SKIPPED, detail="not used")
        executable = find_tool("pmd", exclude_under=ctx.repo)
        if executable is None:
            return EngineResult(
                self.name,
                status=EngineStatus.MISSING,
                detail="pmd not found; run `install-engines --only pmd`",
            )
        if shutil.which("java") is None:
            return EngineResult(self.name, status=EngineStatus.MISSING, detail="java not found")
        # The clones metric waits for PMD, so it must end within that engine's budget too.
        timeout = min(ctx.policy.engine(self.name).timeout_s, ctx.policy.engine("clones").timeout_s)
        limit = ctx.policy.limits.max_file_bytes
        report = PmdReport()
        version, duration = "", 0
        for language, (pmd_language, suffix) in _LANGUAGES.items():
            paths = [
                p
                for p in corpus
                if ctx.language(p) == language and len(ctx.head.read(p) or b"") <= limit
            ]
            if not paths:
                continue
            with tempfile.TemporaryDirectory(prefix="caliper-pmd-") as scratch:
                root = Path(scratch).resolve()
                names = stage(
                    ctx.head.read,
                    paths,
                    root / "src",
                    suffixes=dict.fromkeys(_EXTENSIONS, suffix),
                    replacements=_SUPPRESSIONS,
                )
                listing = root / "files.txt"
                listing.write_text("".join(f"{root / 'src' / n}\n" for n in names), "utf-8")
                argv = [
                    executable,
                    "cpd",
                    f"--language={pmd_language}",
                    f"--minimum-tokens={ctx.policy.metrics.sc.min_tokens}",
                    "--format=xml",
                    "--no-fail-on-error",
                    f"--file-list={listing}",
                ]
                # An inherited CLASSPATH would be added to PMD's own.
                proc = run_process(argv, root, timeout, env={"CLASSPATH": ""})
            duration += proc.duration_ms
            pairs: list[ClonePair] = []
            unparsed: list[str] = []
            status, detail = proc.failure_status, _JVM_NOTICE.sub("", proc.stderr_text)
            if status is None and proc.returncode not in _EXIT_CODES:
                status, detail = EngineStatus.CRASHED, f"exit {proc.returncode}: {detail}"
            if status is None:
                try:
                    version, pairs, unparsed = _parse(proc.stdout, names)
                except (ET.ParseError, ValueError, KeyError) as exc:
                    status, detail = EngineStatus.CRASHED, f"unparseable pmd output: {exc!r}"
            if status is not None:
                return EngineResult(self.name, version or None, status, detail[:500], duration)
            report.pairs += pairs
            report.unparsed += unparsed
        report.pairs.sort()
        report.unparsed.sort()
        return EngineResult(self.name, version or None, duration_ms=duration, data=report)
