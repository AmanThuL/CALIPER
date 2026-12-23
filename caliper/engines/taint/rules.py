"""The rule files, and the two derived rules that follow a value into a local function."""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path
from typing import Any

from caliper.config.loader import data_path
from caliper.engines.secrets import Level, Proof
from caliper.errors import ConfigError
from caliper.schema.v1_1 import Confidence

KINDS = frozenset({"sql", "shell", "code", "data", "path", "url", "redirect", "markup", "document"})
"""What makes the sink of a taint rule dangerous, see :mod:`caliper.engines.taint.flows`."""


@dataclass(frozen=True)
class Rule:
    id: str
    languages: frozenset[str]
    cwe: int
    level: Level
    confidence: Confidence
    proof: Proof
    kind: str
    remediation: str
    message: str
    prefilter: re.Pattern[bytes] | None
    """A file that does not match cannot contain a source of the rule."""
    body: dict[str, Any]
    paths: frozenset[str] | None = None
    """Files the rule is limited to, for a derived rule."""


# Every source of a taint rule needs one of these strings in the file.
_SOURCE_HINTS = {
    "py": rb"\brequest\b|@[\w.]+\.(route|get|post|put|delete|patch|websocket|api_route)\s*\(|get_(query_|body_)?argument|queryStringParameters|pathParameters|\bevent\b|\breceive_(text|json|bytes)\b",
    "js": rb"\b(req|request|_req|event)\b|\bctx\.|@(Query|Param|Body|Headers)\b|\b(GET|POST|PUT|PATCH|DELETE)\b|FormData",
    "dom": rb"location|document\.|window\.name|URLSearchParams|useSearchParams|\breq\.",
}


def _rule(body: dict[str, Any], source: str) -> Rule:
    try:
        meta = body["metadata"]
        taint = "taint" in body
        cwe = re.fullmatch(r"CWE-(\d+)", meta["cwe"])
        if cwe is None or meta["proof"] != ("taint" if taint else "pattern"):
            raise ValueError("inconsistent cwe or proof")
        if taint and meta["kind"] not in KINDS:
            raise ValueError(f"unknown kind {meta['kind']!r}")
        languages = frozenset(body["languages"])
        hint = None
        if taint:
            family = "py" if "python" in languages else "dom" if "dom" in body["id"] else "js"
            hint = re.compile(_SOURCE_HINTS[family])
        return Rule(
            id=body["id"],
            languages=languages,
            cwe=int(cwe[1]),
            level=Level(meta["severity"]),
            confidence=Confidence(meta["confidence"]),
            proof=meta["proof"],
            kind=meta.get("kind", ""),
            remediation=meta["remediation"],
            message=body["message"],
            prefilter=hint,
            body=body,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(f"{source}: invalid rule {body.get('id')!r}: {exc}") from exc


@cache
def load_rules(directory: Path | None = None) -> tuple[Rule, ...]:
    """The curated rules, sorted by id."""
    import yaml

    rules: dict[str, Rule] = {}
    for path in sorted((directory or data_path("rules")).glob("*.yaml")):
        try:
            bodies = yaml.safe_load(path.read_bytes())["rules"]
        except (yaml.YAMLError, KeyError, TypeError) as exc:
            raise ConfigError(f"{path}: invalid rule file: {exc}") from exc
        for body in bodies:
            rule = _rule(body, path.name)
            if rule.id in rules:
                raise ConfigError(f"duplicate rule id {rule.id}")
            rules[rule.id] = rule
    if not rules:
        raise ConfigError("no security rules found")
    return tuple(rules[name] for name in sorted(rules))


# -- flows through a function of the same file -------------------------------

ARGUMENT = "--argument"
"""Suffix of a rule that reports request data handed to a function of the same file."""
PARAMETER = "--parameter"
"""Suffix of a rule that reports a parameter reaching the sink of the original rule."""
RESULT = "--result"
"""Suffix of a rule that reports the result of a local function reaching the original sink."""

_ARGUMENT_SINKS: dict[str, list[Any]] = {
    "python": [
        "$CALLEE(..., $X, ...)",
        "$CALLEE(..., $KEY=$X, ...)",
        "$OBJ.$CALLEE(..., $X, ...)",
        "$OBJ.$CALLEE(..., $KEY=$X, ...)",
    ],
    "javascript": ["$CALLEE(..., $X, ...)", "$OBJ.$CALLEE(..., $X, ...)"],
}
# The engine rejects a regular expression of 32000 characters.
_LONGEST_PATTERN = 30_000
_RESULT_SOURCES: list[Any] = ["$CALLEE(...)", "$OBJ.$CALLEE(...)"]
_PARAMETER_SOURCES: dict[str, list[Any]] = {
    "python": [
        "def $CALLEE(..., $PARAMETER, ...):\n    ...",
        "def $CALLEE(..., $PARAMETER: $TYPE, ...):\n    ...",
        "def $CALLEE(..., $PARAMETER=$DEFAULT, ...):\n    ...",
        "def $CALLEE(..., $PARAMETER: $TYPE = $DEFAULT, ...):\n    ...",
    ],
    "javascript": [
        "function $CALLEE(..., $PARAMETER, ...) { ... }",
        "function $CALLEE(..., $PARAMETER: $TYPE, ...) { ... }",
        "(..., $PARAMETER, ...) => { ... }",
        "(..., $PARAMETER: $TYPE, ...) => { ... }",
        "class $CLASS { ... $CALLEE(..., $PARAMETER, ...) { ... } ... }",
        "class $CLASS { ... $CALLEE(..., $PARAMETER: $TYPE, ...) { ... } ... }",
    ],
}


# With a handler as a sink, the engine does not report the sinks inside of it.
_NOT_A_FUNCTION = {
    "metavariable": "$X",
    "regex": r"(?s)^(?!(?:async\s+)?(?:function\b|\w+\s*=>|\([^()]*\)[^()=]*=>)|lambda\b)",
}


def _family(rule: Rule) -> str:
    return "python" if "python" in rule.languages else "javascript"


def _derived(rule: Rule, suffix: str, **changes: Any) -> Rule:
    taint = {**rule.body["taint"], **changes}
    body = {**rule.body, "id": rule.id + suffix, "taint": taint}
    return replace(rule, id=body["id"], body=body, prefilter=None)


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


# What the sinks call `subprocess.$F` and `child_process.$F`.
_LAUNCHERS = frozenset(
    {"run", "call", "Popen", "check_call", "check_output", "spawn", "spawnSync", "execFile", "exec"}
)


def sink_names(rules: tuple[Rule, ...], language: str) -> frozenset[str]:
    """Every name a call that reaches a sink of the critical rules can have, and some more."""
    sinks = [r.body["taint"]["sinks"] for r in followed(rules) if language in r.languages]
    words = {w for text in _strings(sinks) for w in re.findall(r"[A-Za-z_]\w+", text)}
    return _LAUNCHERS | words


def argument_rules(rules: tuple[Rule, ...], helpers: Mapping[str, frozenset[str]]) -> list[Rule]:
    """One rule per language: which local function is given request data?

    ``helpers`` holds the functions of each file that are worth asking about.
    """
    found = []
    for language in ("python", "javascript"):
        # All of them have the same sources. Some paths and URLs are cleaned in ways that mean
        # nothing to a shell or a database, so a stricter rule is the better model.
        candidates = [r for r in followed(rules) if _family(r) == language]
        base = min(
            candidates, key=lambda r: (r.kind in ("path", "url", "markup"), r.id), default=None
        )
        if base is None or not helpers:
            continue
        where = [_NOT_A_FUNCTION, {"focus": "$X"}]
        calls = _ARGUMENT_SINKS[language]
        sinks = [{"any": calls, "where": [named, *where]} for named in _named(helpers)]
        rule = _derived(base, ARGUMENT, sinks=sinks)
        found.append(replace(rule, paths=frozenset(helpers)))
    return found


def _named(functions: Mapping[str, frozenset[str]]) -> list[dict[str, str]]:
    """Conditions of which one holds for every such function."""
    names = sorted({re.escape(n) for called in functions.values() for n in called})
    parts: list[str] = []
    for name in names:
        if parts and len(parts[-1]) + len(name) < _LONGEST_PATTERN:
            parts[-1] += f"|{name}"
        else:
            parts.append(name)
    return [{"metavariable": "$CALLEE", "regex": f"^({part})$"} for part in parts]


def result_rules(rules: tuple[Rule, ...], functions: Mapping[str, frozenset[str]]) -> list[Rule]:
    """The critical rules with the results of some functions in place of request data.

    Not for URLs and markup: whether the function fixes the host or writes a tag is not visible
    where it is called.
    """
    sources = [{"any": _RESULT_SOURCES, "where": [named]} for named in _named(functions)]
    return [
        replace(_derived(rule, RESULT, sources=sources), paths=frozenset(functions))
        for rule in followed(rules)
        if functions and rule.kind not in ("url", "markup")
    ]


def followed(rules: tuple[Rule, ...]) -> list[Rule]:
    """The rules whose flows are also found when they pass through a local function."""
    return [
        r for r in rules if r.level is Level.CRITICAL and "taint" in r.body and r.kind != "document"
    ]


def parameter_rules(rules: tuple[Rule, ...]) -> list[Rule]:
    """The critical rules with any parameter in place of request data."""
    return [
        _derived(
            rule,
            PARAMETER,
            sources=[
                {"any": _PARAMETER_SOURCES[_family(rule)], "where": [{"focus": "$PARAMETER"}]}
            ],
        )
        for rule in followed(rules)
    ]
