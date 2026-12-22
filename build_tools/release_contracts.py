"""What the versioning standard compares between releases, and which changes break a gate.

The classification follows docs/VERSIONING.md section 4. Used by release.py.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from typing import Any

_BANDS_THAT_GATE = ("BLOCK", "REVIEW")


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


def cli_surface(parser: argparse.ArgumentParser, name: str = "caliper") -> dict[str, Any]:
    """Every command of a parser with its options: what scripts and CI depend on."""
    options: dict[str, Any] = {}
    found: dict[str, Any] = {name: options}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for command, sub in action.choices.items():
                found.update(cli_surface(sub, f"{name} {command}"))
        elif not isinstance(action, argparse._HelpAction | argparse._VersionAction):
            default = action.default
            options[max(action.option_strings, key=len, default=action.dest)] = {
                "required": action.required,
                "default": default if isinstance(default, bool | int | str) else None,
                "choices": sorted(map(str, action.choices)) if action.choices else None,
            }
    return found


def _mcp_surface() -> dict[str, Any]:
    from caliper.mcp.server import _tools

    return {
        tool.name: {
            "parameters": sorted(tool.inputSchema.get("properties", {})),
            "required": sorted(tool.inputSchema.get("required", [])),
        }
        for tool in _tools()
    }


def _option_breaks(command: str, old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    for flag, spec in old.items():
        now = new.get(flag)
        if now is None:
            problems.append(f"`{command}` lost {flag}")
            continue
        if now["default"] != spec["default"]:
            problems.append(f"`{command} {flag}` changed its default")
        choices = set(spec["choices"] or ())
        if choices - set(now["choices"] or choices):
            problems.append(f"`{command} {flag}` lost a choice")
    problems.extend(
        f"`{command}` now requires {flag}"
        for flag, spec in new.items()
        if spec["required"] and not old.get(flag, {}).get("required")
    )
    return problems


def _tool_breaks(tool: str, old: dict[str, Any], new: dict[str, Any] | None) -> list[str]:
    if new is None:
        return [f"MCP tool {tool} removed"]
    problems: list[str] = []
    if missing := sorted(set(old["parameters"]) - set(new["parameters"])):
        problems.append(f"MCP tool {tool} lost {missing}")
    if added := sorted(set(new["required"]) - set(old["required"])):
        problems.append(f"MCP tool {tool} now requires {added}")
    return problems


def surface_breaks(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Removed or newly demanding parts of the command line and the MCP tools."""
    problems: list[str] = []
    for command, options in old["cli"].items():
        if command in new["cli"]:
            problems.extend(_option_breaks(command, options, new["cli"][command]))
        else:
            problems.append(f"command `{command}` removed")
    for tool, spec in old["mcp"].items():
        problems.extend(_tool_breaks(tool, spec, new["mcp"].get(tool)))
    return problems


def load_contracts() -> Contracts:
    """Contracts of the installed Caliper package."""
    from caliper.cli import build_parser
    from caliper.config.loader import load_default_policy, load_languages
    from caliper.config.models import RULE_CATALOG
    from caliper.schema.v1_1 import (
        SCHEMA_VERSION,
        ExitCode,
        Verdict,
        compute_fingerprint,
        report_json_schema,
    )

    policy = load_default_policy()
    rules = {
        rule_id: {
            "code": spec.code,
            "metric": spec.metric,
            "band": policy.rules[rule_id].band.value,
            "enforced": policy.rules[rule_id].enforced,
            "thresholds": dict(policy.rules[rule_id].thresholds),
        }
        for rule_id, spec in sorted(RULE_CATALOG.items())
    }
    probe = compute_fingerprint(
        "COC-001", "pkg/mod.py", "Class.method", {"snippet": "a  b", "line": 3, "names": ["b", "a"]}
    )
    data = {
        "schema_version": SCHEMA_VERSION,
        "rules": rules,
        "retired_rules": {},
        "engines": {
            name: engine.criticality.value
            for name, engine in sorted(policy.engines.items())
            if engine.required
        },
        "gating_language_limits": {
            key: {
                "gm_max_loc": language.thresholds.gm_max_loc,
                "gm_max_public_symbols": language.thresholds.gm_max_public_symbols,
            }
            for key, language in sorted(load_languages().languages.items())
            if language.status.value == "active"
        },
        "enforcement": policy.enforcement.model_dump(mode="json"),
        "exit_codes": {code.name: int(code) for code in ExitCode},
        "verdicts": sorted(v.value for v in Verdict),
        "policy_version": policy.version,
        "fingerprint_probe": probe,
        "cli": cli_surface(build_parser()),
        "mcp": _mcp_surface(),
    }
    return Contracts(data, normalise_schema(report_json_schema()))


def gate_rank(rule: dict[str, Any] | None) -> int:
    """Effect of a rule on the effective verdict: 2 BLOCK, 1 REVIEW, 0 does not gate."""
    if rule is None or rule["band"] not in _BANDS_THAT_GATE:
        return 0
    return 2 if rule["band"] == "BLOCK" and rule["enforced"] else 1


def schema_breaks(old: Any, new: Any, path: str = "$") -> list[str]:
    """Changes between two normalised schemas that break a consumer of the old one."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        return []
    problems: list[str] = []
    for key in ("properties", "$defs"):
        for name, sub in old.get(key, {}).items():
            where = f"{path}.{name}"
            if name not in new.get(key, {}):
                problems.append(f"schema: {where} removed")
            elif name != "schema_version":
                problems.extend(schema_breaks(sub, new[key][name], where))
    for key in ("type", "$ref", "const", "anyOf"):
        if key in old and old[key] != new.get(key):
            problems.append(f"schema: type of {path} changed")
            break
    if removed := [v for v in old.get("enum", []) if v not in new.get("enum", [])]:
        problems.append(f"schema: {path} lost enum values {removed}")
    if optional := sorted(set(old.get("required", [])) - set(new.get("required", []))):
        problems.append(f"schema: {path} no longer requires {optional}")
    for key in ("items", "additionalProperties"):
        if key in old:
            problems.extend(schema_breaks(old[key], new.get(key, {}), f"{path}[]"))
    return problems


def _rule_breaks(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    for rule_id, rule in new.items():
        previous = old.get(rule_id)
        if gate_rank(rule) > gate_rank(previous):
            problems.append(f"rule {rule_id} gates more strictly by default")
        elif previous and gate_rank(rule) and gate_rank(previous):
            problems.extend(
                f"rule {rule_id}: threshold {key} tightened"
                for key, value in rule["thresholds"].items()
                if key in previous["thresholds"] and value < previous["thresholds"][key]
            )
    for rule_id, previous in old.items():
        rule = new.get(rule_id)
        if gate_rank(previous) and rule is None:
            problems.append(f"gating rule {rule_id} retired")
        elif previous["band"] == "BLOCK" and rule is not None and not gate_rank(rule):
            problems.append(f"BLOCK rule {rule_id} demoted to a non-gating band")
    return problems


def _engine_breaks(old: dict[str, str], new: dict[str, str]) -> list[str]:
    problems: list[str] = []
    for name, criticality in new.items():
        if name not in old:
            problems.append(f"engine {name} became required")
        elif criticality == "security" != old[name]:
            problems.append(f"engine {name} now fails closed")
    return problems


def _limit_breaks(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    return [
        f"{language}: {key} tightened"
        for language, limits in new.items()
        for key, value in limits.items()
        if value < old.get(language, {}).get(key, value)
    ]


def breaking_changes(old: Contracts, new: Contracts) -> list[str]:
    """What, between two releases, the standard only allows in a MAJOR release."""
    before, after = old.data, new.data
    problems = _rule_breaks(before["rules"], after["rules"])
    problems += _engine_breaks(before["engines"], after["engines"])
    problems += _limit_breaks(before["gating_language_limits"], after["gating_language_limits"])
    problems += [
        f"default enforcement.{key} became {value}"
        for key, value in after["enforcement"].items()
        if value != before["enforcement"].get(key) and value in ("enforce", "fail_closed")
    ]
    for key, label in (
        ("exit_codes", "exit codes"),
        ("verdicts", "verdict values"),
        ("policy_version", "policy file version"),
        ("fingerprint_probe", "finding fingerprints"),
    ):
        if after[key] != before[key]:
            problems.append(f"{label} changed")
    problems.extend(surface_breaks(before, after))
    problems.extend(schema_breaks(old.schema, new.schema))
    return problems
