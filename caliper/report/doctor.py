"""What this installation can actually run: engines, tools and offline registry data.

``caliper doctor`` answers "why is my run INCOMPLETE" without running an analysis.
"""

from __future__ import annotations

import importlib.metadata
import json
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from caliper.config.models import Policy
from caliper.core.pipeline import ENGINE_NAMES, engine_factory
from caliper.engines.base import engine_home, find_tool, run_process
from caliper.registry.bloom import load_filter

__all__ = ["diagnose", "registry_status", "render_doctor", "render_registry"]

# Engines that shell out to a tool of the same purpose; the others run inside Caliper.
_TOOLS = {
    "biome": "biome",
    "codeql": "codeql",
    "pmd": "pmd",
    "pyright": "pyright",
    "ruff": "ruff",
    "semgrep": "semgrep",
    "tsc": "tsc",
}
_PACKAGES = {"vulture": "vulture"}
_VERSION_TIMEOUT_S = 60.0


def _tool_version(executable: Path) -> str | None:
    proc = run_process([executable, "--version"], executable.parent, _VERSION_TIMEOUT_S)
    if proc.failure_status is not None or proc.returncode != 0:
        return None
    # Some tools print a banner first; the version is the first line that has a number.
    lines = proc.stdout_text.splitlines()
    return next((line.strip()[:80] for line in lines if re.search(r"\d+\.\d+", line)), None)


def _engine(
    name: str, policy: Policy, repo: Path | None, load: Callable[[str], Any]
) -> dict[str, Any]:
    settings = policy.engine(name)
    found: dict[str, Any] = {
        "name": name,
        "required": settings.required,
        "status": "ok",
        "version": None,
        "path": None,
        "detail": "",
    }
    try:
        load(name)
    except Exception as exc:
        found["status"] = "missing"
        found["detail"] = f"engine not available: {type(exc).__name__}: {exc}"[:200]
        return found
    if tool := _TOOLS.get(name):
        executable = find_tool(tool, exclude_under=repo)
        if executable is None:
            found["status"] = "missing"
            found["detail"] = f"{tool} not found"
            return found
        found["path"] = str(executable)
        found["version"] = _tool_version(executable)
        if found["version"] is None:
            found["status"] = "broken"
            found["detail"] = f"{tool} --version failed"
    elif package := _PACKAGES.get(name):
        try:
            found["version"] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            found["status"] = "missing"
            found["detail"] = f"Python package {package} is not installed"
    else:
        found["detail"] = "built in"
    return found


def registry_status(
    policy: Policy, repo: Path | None = None, *, now: datetime | None = None
) -> dict[str, Any]:
    """The offline filters and the lookup cache the registry engine would read."""
    now = now or datetime.now(UTC)
    configured = policy.registry.cache_dir
    directory = Path(configured).expanduser() if configured else engine_home() / "cache"
    if not directory.is_absolute() and repo is not None:
        directory = repo / directory
    filters: dict[str, Any] = {}
    for ecosystem in ("pypi", "npm"):
        found = load_filter(directory / f"{ecosystem}.bloom", ecosystem)
        filters[ecosystem] = (
            None
            if found is None
            else {
                "names": found.count,
                "snapshot": found.snapshot.isoformat(timespec="seconds"),
                "age_days": max(0, (now - found.snapshot).days),
            }
        )
    cache = directory / "lookups.json"
    return {
        "directory": str(directory),
        "live_lookup": policy.registry.live_lookup,
        "filters": filters,
        "lookup_cache_bytes": cache.stat().st_size if cache.is_file() else 0,
    }


def diagnose(
    policy: Policy,
    versions: Mapping[str, str | int],
    repo: Path | None = None,
    *,
    load: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """``ok`` is False when a required engine cannot run, so every gate would be INCOMPLETE."""
    loader = load or (lambda name: engine_factory(name)())
    engines = [_engine(name, policy, repo, loader) for name in ENGINE_NAMES]
    return {
        "ok": all(e["status"] == "ok" for e in engines if e["required"]),
        "versions": dict(versions),
        "engine_directory": str(engine_home()),
        "engines": engines,
        "registry": registry_status(policy, repo),
    }


def render_registry(status: Mapping[str, Any]) -> str:
    lines = [
        f"registry data: {status['directory']}",
        f"live lookup: {'on' if status['live_lookup'] else 'off'}",
    ]
    for ecosystem, found in status["filters"].items():
        lines.append(
            f"  {ecosystem}: no offline filter (run `caliper registry refresh`)"
            if found is None
            else f"  {ecosystem}: {found['names']} names, snapshot {found['snapshot']} "
            f"({found['age_days']} days old)"
        )
    lines.append(f"  lookup cache: {status['lookup_cache_bytes']} bytes")
    return "\n".join(lines) + "\n"


def render_doctor(report: Mapping[str, Any]) -> str:
    lines = [
        " ".join(f"{k}={v}" for k, v in sorted(report["versions"].items())),
        f"engine directory: {report['engine_directory']}",
    ]
    for engine in report["engines"]:
        note = engine["version"] or engine["detail"]
        kind = "required" if engine["required"] else "optional"
        lines.append(
            f"  {engine['name']:<13}{engine['status']:<9}{kind:<10}{json.dumps(note)[1:-1]}"
        )
    lines.append(render_registry(report["registry"]).rstrip("\n"))
    if report["ok"]:
        lines.append("All required engines can run.")
    else:
        lines.append(
            "A required engine cannot run, so gate results will be INCOMPLETE. "
            "Install the pinned engines with `install-engines`."
        )
    return "\n".join(lines) + "\n"
