"""Which release number a contract change needs: wiki/Versioning-Standard.md section 4 as code.

Changes to known keys are judged here. A change to any other default of the policy or the
language profiles is *undecided*: nobody has said yet whether it can fail a merge, so
``release.py check`` refuses it until the changelog declares its level. Used by release.py.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from release_contracts import Contracts

_BANDS_THAT_GATE = ("BLOCK", "REVIEW", "INCOMPLETE")
_LOWER_IS_STRICTER = frozenset(
    {
        "added_unreachable_lines",
        "growth_loc",
        "max_cognitive",
        "new_duplicated_lines",
        "new_escapes",
    }
)
_HIGHER_IS_STRICTER = frozenset({"max_distance", "min_age_days", "top_n"})

# Level of a key that is part of a rule, engine or language judged as a whole.
_JUDGED = "patch"

Path = tuple[str, ...]


class _Absent:
    def __repr__(self) -> str:
        return "absent"


_ABSENT = _Absent()


@dataclass
class Changes:
    """What differs between two releases, by the release number it needs."""

    major: list[str] = field(default_factory=list)
    minor: list[str] = field(default_factory=list)
    undecided: list[str] = field(default_factory=list)
    """Changes to declare; each text is what the declaration has to repeat."""


def _declared_level(changelog: str, text: str) -> str | None:
    """Level stated by a changelog entry ``- [minor] `key` old -> new: reason``."""
    entries = " ".join(changelog.split())
    return next((v for v in ("major", "minor", "patch") if f"- [{v}] {text}: " in entries), None)


def gate_rank(rule: Mapping[str, Any] | None) -> int:
    """Effect of a rule on the effective verdict: 2 BLOCK, 1 REVIEW or INCOMPLETE, 0 none."""
    if rule is None or rule["band"] not in _BANDS_THAT_GATE:
        return 0
    return 2 if rule["band"] == "BLOCK" and rule["enforced"] else 1


# -- schemas -----------------------------------------------------------------

_LOWER_BOUNDS = ("minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties")
_UPPER_BOUNDS = ("maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties")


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


def format_breaks(old: Any, new: Any, path: str) -> list[str]:
    """Why a file that was valid under the schema ``old`` may be rejected by ``new``."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        # A JSON Schema may be a bare boolean: False accepts nothing, True everything.
        return [] if old is False or new is True or old == new else [f"{path} accepts less"]
    problems: list[str] = []
    accepted = new.get("properties", {})
    for name, sub in old.get("properties", {}).items():
        if name in accepted:
            problems.extend(format_breaks(sub, accepted[name], f"{path}.{name}"))
        else:
            problems.append(f"{path}.{name} removed")
    if required := sorted(set(new.get("required", [])) - set(old.get("required", []))):
        problems.append(f"{path} now requires {required}")
    alternatives = new.get("anyOf", [new])
    for option in old.get("anyOf", [old]):
        if not any(_accepts(option, other) for other in alternatives):
            problems.append(f"{path} accepts less")
            break
    for key in ("items", "additionalProperties"):
        if key in new or key in old:
            problems.extend(format_breaks(old.get(key, True), new.get(key, True), f"{path}[]"))
    return problems


def _accepts(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """Whether every scalar that satisfies ``old`` satisfies ``new``."""
    if "type" in new and new["type"] != old.get("type"):
        return new["type"] == "number" and old.get("type") == "integer"
    values = old["enum"] if "enum" in old else [old["const"]] if "const" in old else None
    if "enum" in new and (values is None or not set(values) <= set(new["enum"])):
        return False
    if "const" in new and values != [new["const"]]:
        return False
    if "pattern" in new and new["pattern"] != old.get("pattern"):
        return False
    below = any(k in new and (k not in old or new[k] > old[k]) for k in _LOWER_BOUNDS)
    above = any(k in new and (k not in old or new[k] < old[k]) for k in _UPPER_BOUNDS)
    return not below and not above


# -- command line and MCP tools ----------------------------------------------


def _option_breaks(command: str, old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    for flag, spec in old.items():
        now = new.get(flag)
        if now is None:
            problems.append(f"`{command}` lost {flag}")
            continue
        if now["default"] != spec["default"]:
            problems.append(f"`{command} {flag}` changed its default")
        if now["takes_value"] != spec["takes_value"]:
            problems.append(f"`{command} {flag}` changed whether it takes a value")
        if now["choices"] and not set(spec["choices"] or ("any",)) <= set(now["choices"]):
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


def _surface_breaks(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    for command, options in old["cli"].items():
        if command in new["cli"]:
            problems.extend(_option_breaks(command, options, new["cli"][command]))
        else:
            problems.append(f"command `{command}` removed")
    for tool, spec in old["mcp"].items():
        problems.extend(_tool_breaks(tool, spec, new["mcp"].get(tool)))
    return problems


# -- rules, engines and languages as a whole ----------------------------------


def _judge_rules(old: dict[str, Any], new: dict[str, Any], changes: Changes) -> None:
    for rule_id in sorted(set(old) | set(new)):
        before, after = old.get(rule_id), new.get(rule_id)
        if after is None:
            changes.major.append(f"rule {rule_id} retired")
        elif gate_rank(after) > gate_rank(before):
            changes.major.append(f"rule {rule_id} gates more strictly by default")
        elif before is None:
            changes.minor.append(f"rule {rule_id} added")
        elif before["band"] == "BLOCK" and not gate_rank(after):
            changes.major.append(f"BLOCK rule {rule_id} demoted to a non-gating band")
        elif (before["band"], before["enforced"]) != (after["band"], after["enforced"]):
            changes.minor.append(f"rule {rule_id} changed its default band")


_ENGINE_ROLE = ("required", "criticality")


def _engine_rank(engine: Mapping[str, Any] | None) -> int:
    """What an engine failure does: 2 security, 1 advisory, 0 nothing (not required)."""
    if engine is None or not engine["required"]:
        return 0
    return 2 if engine["criticality"] == "security" else 1


def _judge_engines(old: dict[str, Any], new: dict[str, Any], changes: Changes) -> None:
    for name in sorted(set(old) | set(new)):
        before, after = _engine_rank(old.get(name)), _engine_rank(new.get(name))
        if name not in new:
            changes.major.append(f"engine {name} removed: policies that name it are rejected")
        elif after > before:
            changes.major.append(
                f"engine {name} " + ("became required" if before == 0 else "now fails closed")
            )
        elif before == 2 and after < 2:
            changes.major.append(f"security engine {name} no longer fails closed")
        elif name not in old or any(old[name][k] != new[name][k] for k in _ENGINE_ROLE):
            changes.minor.append(f"engine {name} added or its role changed")


def _active(language: Mapping[str, Any] | None) -> bool:
    return language is not None and language["status"] == "active"


def _judge_languages(old: dict[str, Any], new: dict[str, Any], changes: Changes) -> None:
    for name in sorted(set(old) | set(new)):
        if name not in new:
            changes.major.append(f"language {name} removed")
        elif _active(new[name]) and not _active(old.get(name)):
            changes.major.append(f"language {name} is now analysed")
        elif _active(old.get(name)) and not _active(new[name]):
            changes.major.append(f"language {name} is no longer analysed")


# -- single defaults ----------------------------------------------------------


def _leaves(node: Any, path: Path) -> Iterator[tuple[Path, Any]]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, (*path, key))
    else:
        yield path, node


def _limit(old: Any, new: Any, *, gates: bool, lower_is_stricter: bool = True) -> str | None:
    if _ABSENT in (old, new):
        return None
    return "major" if gates and (new < old) is lower_is_stricter else "minor"


def _level_of(path: Path, old: Any, new: Any, before: dict, after: dict) -> str | None:
    """Level of one changed default, None when a person has to say."""
    rules = after["rules"]

    def advisory(*rule_ids: str) -> str | None:
        """Minor as long as no rule that reads the key gates."""
        return None if any(gate_rank(rules.get(r)) for r in rule_ids) else "minor"

    match path:
        case ("rules", _, "band" | "enforced"):
            return _JUDGED
        case ("rules", _, "code" | "metric"):
            return "minor"  # a renamed code is an error of its own
        case ("rules", rule_id, "thresholds", key):
            if rule_id not in before["rules"]:
                return _JUDGED
            if new is _ABSENT:
                return "major"  # policies that set it are rejected
            if key in _LOWER_IS_STRICTER or key in _HIGHER_IS_STRICTER:
                gates = gate_rank(rules[rule_id]) > 0
                lower = key in _LOWER_IS_STRICTER
                return _limit(old, new, gates=gates, lower_is_stricter=lower) or advisory(rule_id)
            return advisory(rule_id)
        case ("policy", "engines", _, "required" | "criticality"):
            return _JUDGED
        case ("policy", "engines", name, "timeout_s"):
            if old is _ABSENT:
                return "minor"
            required = _engine_rank(after["policy"]["engines"].get(name)) > 0
            return _limit(old, new, gates=required) or "minor"
        case ("policy", "enforcement", "mode" | "incomplete_security"):
            return "major"
        case ("policy", "enforcement", "incomplete_advisory"):
            return "major" if new == "fail_closed" else "minor"
        case ("policy", "advisory_weights", _):
            return "minor"
        case ("policy", "metrics", "coc", "excess_threshold"):
            return advisory("COC-002")
        case ("policy", "metrics", "sc", "min_tokens"):
            return _limit(old, new, gates=gate_rank(rules.get("SC-001")) > 0)
        case ("policy", "metrics", "sc", "semantic_enabled" | "semantic_weight"):
            return "minor"  # changes the score only
        case ("policy", "metrics", "dep", "max_fan_out"):
            return advisory("DEP-001")
        case ("policy", "metrics", "chr", _):
            return advisory("CHR-001", "CHR-002")
        case ("policy", "metrics", "ssd", _, "major" | "minor"):
            return advisory("SSD-001")
        case ("policy", "metrics", "prv", _):
            return advisory("PRV-001", "PRV-002", "PRV-003")
        case ("policy", "exclude"):
            # Fewer patterns: more files are judged. More: CFG-002 asks for a review of them.
            return "major"
        case ("policy", "extend_exclude"):
            return "major"  # more patterns hide files, fewer judge more
        case ("policy", "include_tests", metric):
            if _ABSENT in (old, new):
                return None
            ranks = [gate_rank(r) for r in rules.values() if r["metric"] == metric]
            strongest = max(ranks, default=0)
            return "major" if strongest == 2 or (new and strongest) else "minor"
        case ("languages", name, *_) if name not in after["languages"] or (
            name not in before["languages"] and _active(after["languages"][name])
        ):
            return _JUDGED
        case ("languages", _, "status"):
            return _JUDGED
        case ("languages", _, "display" | "tier"):
            return "minor"
        case ("languages", name, "thresholds", key):
            if not _active(after["languages"].get(name)):
                return "minor"
            rule = {
                "gm_max_loc": "GM-001",
                "gm_max_public_symbols": "GM-001",
                "floc_max": "FLOC-001",
                "ncs_max_depth": "NCS-001",
            }.get(key)
            return _limit(old, new, gates=gate_rank(rules.get(rule)) > 0) if rule else None
        case ("languages", name, "extensions" | "filenames" | "interpreters" | "test_globs"):
            # Unless something is no longer read, this may be a mere detection fix.
            lost = _active(before["languages"].get(name)) and set(_items(old)) - set(_items(new))
            return "major" if lost and path[2] != "test_globs" else None
    return None


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _describe(path: Path, old: Any, new: Any) -> str:
    name = f"`{'.'.join(path)}`"
    if isinstance(old, list) and isinstance(new, list):
        added = [f"+{_text(item)}" for item in new if item not in old]
        removed = [f"-{_text(item)}" for item in old if item not in new]
        return f"{name} {', '.join([*added, *removed])}"
    return f"{name} {_text(old)} -> {_text(new)}"


def _text(value: Any) -> str:
    return repr(value) if value is _ABSENT else json.dumps(value, ensure_ascii=False)


def _same(old: Any, new: Any) -> bool:
    if isinstance(old, list) and isinstance(new, list):
        return sorted(map(repr, old)) == sorted(map(repr, new))
    return old == new


def _judge_defaults(
    before: dict[str, Any], after: dict[str, Any], changelog: str, changes: Changes
) -> None:
    keys = ("rules", "policy", "languages", "other_source", "requires_python")
    old = dict(leaf for key in keys for leaf in _leaves(before[key], (key,)))
    new = dict(leaf for key in keys for leaf in _leaves(after[key], (key,)))
    for path in sorted(set(old) | set(new)):
        was, now = old.get(path, _ABSENT), new.get(path, _ABSENT)
        if _same(was, now) or (path[0] == "rules" and path[1] not in after["rules"]):
            continue
        text = _describe(path, was, now)
        level = _level_of(path, was, now, before, after) or _declared_level(changelog, text)
        if level == "major":
            changes.major.append(text)
        elif level == "minor":
            changes.minor.append(text)
        elif level is None:
            changes.undecided.append(text)


def classify(old: Contracts, new: Contracts, changelog: str = "") -> Changes:
    """What changed between two releases. Entries of ``changelog`` settle the undecided."""
    before, after = old.data, new.data
    changes = Changes()
    _judge_rules(before["rules"], after["rules"], changes)
    _judge_engines(before["policy"]["engines"], after["policy"]["engines"], changes)
    _judge_languages(before["languages"], after["languages"], changes)
    _judge_defaults(before, after, changelog, changes)
    for name, spec in before["formats"].items():
        now = after["formats"][name]
        changes.major.extend(format_breaks(spec["schema"], now["schema"], f"{name} file: $"))
        if now["version"] != spec["version"]:
            changes.major.append(f"{name} file version changed")
    for key, label in (
        ("exit_codes", "exit codes"),
        ("verdicts", "verdict values"),
        ("fingerprint_probe", "finding fingerprints"),
    ):
        if after[key] != before[key]:
            changes.major.append(f"{label} changed")
    changes.major.extend(_surface_breaks(before, after))
    changes.major.extend(schema_breaks(old.schema, new.schema))
    for key, label in (
        ("cli", "command line"),
        ("mcp", "MCP tools"),
        ("formats", "file formats"),
        ("schema_version", "report schema version"),
        ("engine_pins", "engine versions"),
    ):
        if after[key] != before[key]:
            changes.minor.append(f"{label} changed")
    return changes


def newly_enforced(old: Contracts | None, new: Contracts) -> list[str]:
    """Rules that block a merge in ``new`` and did not in ``old``."""
    before = old.data["rules"] if old else {}
    return [
        rule_id
        for rule_id, rule in new.data["rules"].items()
        if gate_rank(rule) == 2 and gate_rank(before.get(rule_id)) != 2
    ]
