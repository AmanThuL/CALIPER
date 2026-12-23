"""What the versioning standard compares between releases, read from the installed package.

release_classify.py decides what a difference between two of these means. Used by release.py.
"""

from __future__ import annotations

import argparse
import importlib
import json
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
# Python packages whose version decides what is found; pinned in uv.lock.
_ENGINE_PACKAGES = (
    "pyright",
    "ruff",
    "semgrep",
    "tree-sitter",
    "tree-sitter-javascript",
    "tree-sitter-python",
    "tree-sitter-typescript",
    "vulture",
)


@dataclass(frozen=True)
class Contracts:
    """Everything whose change the versioning standard classifies."""

    data: dict[str, Any]
    schema: dict[str, Any]


def normalise_schema(node: Any) -> Any:
    """Drop annotations, so that editing a docstring is not a schema change."""
    if isinstance(node, list):
        return [normalise_schema(item) for item in node]
    if not isinstance(node, dict):
        return node
    result: dict[str, Any] = {}
    for key, value in node.items():
        if key in ("title", "description", "default", "$comment"):
            continue
        if key in ("properties", "$defs"):
            result[key] = {name: normalise_schema(sub) for name, sub in value.items()}
        else:
            result[key] = normalise_schema(value)
    return result


def inline_refs(schema: dict[str, Any]) -> dict[str, Any]:
    """Replace every ``$ref`` by its definition: the name of a model class is no contract."""
    definitions = schema.get("$defs", {})

    def expand(node: Any) -> Any:
        if isinstance(node, list):
            return [expand(item) for item in node]
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            return expand(definitions[node["$ref"].removeprefix("#/$defs/")])
        return {key: expand(value) for key, value in node.items() if key != "$defs"}

    return expand(schema)


def cli_surface(parser: argparse.ArgumentParser, name: str) -> dict[str, Any]:
    """Every command of a parser with its options: what scripts and CI depend on.

    Each spelling of an option is an entry of its own, so an alias cannot be dropped unseen.
    """
    options: dict[str, Any] = {}
    found: dict[str, Any] = {name: options}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for command, sub in action.choices.items():
                found.update(cli_surface(sub, f"{name} {command}"))
        elif not isinstance(action, argparse._HelpAction | argparse._VersionAction):
            default = action.default
            for spelling in action.option_strings or [action.dest]:
                options[spelling] = {
                    "required": action.required,
                    "default": default if isinstance(default, bool | int | str) else None,
                    "choices": sorted(map(str, action.choices)) if action.choices else None,
                    "takes_value": action.nargs != 0,
                }
    return found


class _ParserBuilt(Exception):
    """Carries the parser of an entry point out of its ``main``."""


def parser_of(main: Callable[[list[str]], Any]) -> argparse.ArgumentParser:
    """The argument parser an entry point builds, taken at its ``parse_args`` call."""

    def stop(parser: argparse.ArgumentParser, *_: Any, **__: Any) -> None:
        raise _ParserBuilt(parser)

    with mock.patch.object(argparse.ArgumentParser, "parse_args", stop):
        try:
            main([])
        except _ParserBuilt as built:
            return built.args[0]
    raise TypeError(f"{main} does not parse its arguments with argparse")


def _script_surfaces(project: dict[str, Any]) -> dict[str, Any]:
    """The command line of every console script the package installs."""
    found: dict[str, Any] = {}
    for script, target in project["scripts"].items():
        module, _, function = target.partition(":")
        main = getattr(importlib.import_module(module), function)
        found.update(cli_surface(parser_of(main), script))
    return found


def _engine_pins(root: Path) -> dict[str, str]:
    """The engine versions CI tests and each release attaches as constraints."""
    lock = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))
    versions = {package["name"]: package.get("version", "") for package in lock["package"]}
    binaries = json.loads((root / "engine/engines.lock.json").read_text(encoding="utf-8"))
    return {
        **{name: versions[name] for name in _ENGINE_PACKAGES},
        **{name: engine["version"] for name, engine in binaries["engines"].items()},
    }


def _mcp_surface() -> dict[str, Any]:
    from caliper.mcp.server import _tools

    return {
        tool.name: {
            "parameters": sorted(tool.inputSchema.get("properties", {})),
            "required": sorted(tool.inputSchema.get("required", [])),
        }
        for tool in _tools()
    }


def _file_format(model: Any) -> dict[str, Any]:
    return {
        "version": model.model_fields["version"].default,
        "schema": normalise_schema(inline_refs(model.model_json_schema())),
    }


def load_contracts() -> Contracts:
    """Contracts of the installed Caliper package."""
    from caliper.config.loader import load_default_policy, load_languages
    from caliper.config.models import RULE_CATALOG, ArchContract, Languages, Policy
    from caliper.schema.v1_1 import (
        SCHEMA_VERSION,
        ExitCode,
        Verdict,
        compute_fingerprint,
        report_json_schema,
    )

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    policy = load_default_policy()
    rules = {
        rule_id: {
            "code": spec.code,
            "metric": spec.metric,
            **policy.rules[rule_id].model_dump(mode="json"),
        }
        for rule_id, spec in sorted(RULE_CATALOG.items())
    }
    # The threshold overrides of the policy are applied, so they need no entry of their own.
    languages = load_languages(policy).model_dump(mode="json", exclude={"version"})
    probe = compute_fingerprint(
        "COC-001", "pkg/mod.py", "Class.method", {"snippet": "a  b", "line": 3, "names": ["b", "a"]}
    )
    data = {
        "schema_version": SCHEMA_VERSION,
        "rules": rules,
        "retired_rules": {},
        "policy": policy.model_dump(mode="json", exclude={"version", "rules", "languages"}),
        "languages": languages.pop("languages"),
        "other_source": languages,
        "formats": {
            "policy": _file_format(Policy),
            "contract": _file_format(ArchContract),
            # Not a file users write: only its version is a contract.
            "languages": {"version": Languages.model_fields["version"].default, "schema": {}},
        },
        "exit_codes": {code.name: int(code) for code in ExitCode},
        "verdicts": sorted(v.value for v in Verdict),
        "fingerprint_probe": probe,
        "cli": _script_surfaces(project),
        "mcp": _mcp_surface(),
        "requires_python": project["requires-python"],
        "engine_pins": _engine_pins(ROOT),
    }
    return Contracts(data, normalise_schema(report_json_schema()))
