"""TypeScript and JavaScript smell detection with the pinned Biome binary."""

from __future__ import annotations

import json
import tempfile
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from caliper.engines.base import EngineResult, EngineStatus, find_tool, run_process
from caliper.engines.staging import ECMA, LintReport, Smell, source_files, stage

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = ["BiomeEngine", "biome_config"]

# Biome has no switch to ignore suppression comments; renaming the marker disables them.
_SUPPRESSIONS = ((b"biome-ignore", b"biome_ignore"),)


def biome_config(rules: list[str]) -> dict[str, Any]:
    """A configuration enabling exactly ``rules`` (``group/name``) and nothing else."""
    groups: dict[str, Any] = {"preset": "none"}
    for rule in rules:
        group, _, name = rule.partition("/")
        groups.setdefault(group, {})[name] = "warn"
    return {
        "linter": {"enabled": True, "rules": groups},
        "formatter": {"enabled": False},
        "assist": {"enabled": False},
        "javascript": {"parser": {"unsafeParameterDecoratorsEnabled": True}},
    }


@cache
def _version(executable: Path) -> str | None:
    proc = run_process([executable, "--version"], executable.parent, 30)
    words = proc.stdout_text.split()
    return words[-1] if proc.returncode == 0 and words else None


class BiomeEngine:
    name = "biome"

    def run(self, ctx: AnalysisContext) -> EngineResult[LintReport]:
        rules = ctx.policy.metrics.ssd.biome
        selected = sorted({*rules.major, *rules.minor})
        paths = source_files(ctx, "SSD", *ECMA)
        if not paths or not selected:
            return EngineResult(self.name, status=EngineStatus.SKIPPED, detail="nothing to lint")
        executable = find_tool("biome", exclude_under=ctx.repo)
        if executable is None:
            return EngineResult(
                self.name,
                status=EngineStatus.MISSING,
                detail="biome not found; run `install-engines --only biome`",
            )
        version = _version(executable)
        limit = ctx.policy.limits.max_file_bytes
        with tempfile.TemporaryDirectory(prefix="caliper-biome-") as scratch:
            root = Path(scratch).resolve()
            source, config = root / "src", root / "config"
            names = stage(ctx.head.read, paths, source, replacements=_SUPPRESSIONS)
            config.mkdir()
            (config / "biome.json").write_text(json.dumps(biome_config(selected)), "utf-8")
            argv = [
                executable,
                "lint",
                f"--config-path={config}",
                "--reporter=json",
                "--max-diagnostics=none",
                f"--files-max-size={limit}",
                "--colors=off",
                ".",
            ]
            proc = run_process(argv, source, ctx.policy.engine(self.name).timeout_s)

        def failed(status: EngineStatus, detail: str) -> EngineResult[LintReport]:
            return EngineResult(self.name, version, status, detail[:500], proc.duration_ms)

        if proc.failure_status is not None:
            return failed(proc.failure_status, proc.stderr_text)
        if proc.returncode not in (0, 1):
            return failed(EngineStatus.CRASHED, f"exit {proc.returncode}: {proc.stderr_text}")
        report = LintReport()
        unparsed: set[str] = set()
        try:
            output = json.loads(proc.stdout)
            processed = output["summary"]["changed"] + output["summary"]["unchanged"]
            if processed < len(names):
                return failed(
                    EngineStatus.CRASHED, f"biome processed {processed} of {len(names)} files"
                )
            for item in output["diagnostics"]:
                category = item["category"]
                if category != "parse" and not category.startswith("lint/"):
                    continue
                location = item["location"]
                path = names[Path(location["path"]).name]
                if category == "parse":
                    unparsed.add(path)
                    continue
                line = max(1, int(location["start"]["line"]))
                end = max(line, int(location["end"]["line"]))
                rule = category.removeprefix("lint/")
                report.smells.append(Smell(path, line, end, rule, item["message"]))
        except (ValueError, KeyError, TypeError) as exc:
            return failed(EngineStatus.CRASHED, f"unparseable biome output: {exc!r}")
        report.smells.sort()
        report.unparsed = sorted(unparsed)
        return EngineResult(self.name, version, duration_ms=proc.duration_ms, data=report)
