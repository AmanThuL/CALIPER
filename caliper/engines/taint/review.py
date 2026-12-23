"""From raw matches of the pattern engine to results that are worth reporting."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from tree_sitter import Node

from caliper.engines.taint import tree as t
from caliper.engines.taint.flows import Flow, Program, Span, Statement, Verdict
from caliper.engines.taint.rules import (
    ARGUMENT,
    PARAMETER,
    Rule,
    argument_rules,
    followed,
    parameter_rules,
    sink_names,
)
from caliper.engines.taint.scope import parameters

# The engine reports one flow per sink. Each round hides the ones that were judged, so that
# another value that reaches the same sink comes to light.
_MAX_ROUNDS = 5

Lines = tuple[int, int]


@dataclass(frozen=True)
class Match:
    path: str
    rule: Rule
    lines: Lines
    names: Mapping[str, Span] = field(hash=False)
    """Where the metavariables were bound."""
    source: Span | None = None
    via: tuple[Span, ...] = ()
    sink: Span | None = None
    steps: tuple[Lines, ...] = ()
    """Lines of source, intermediate variables and sink."""

    @property
    def key(self) -> tuple[object, ...]:
        return self.path, self.rule.id, self.lines, self.source, self.via, self.sink


@dataclass(frozen=True)
class Reviewed:
    match: Match
    certain: bool
    """False when the rule's own confidence is too high for this result."""
    note: str = ""


Execute = Callable[[Mapping[str, bytes], Sequence[Rule]], list[Match]]
"""Runs rules over files."""


def _blanked(source: bytes, spans: Iterable[Span]) -> bytes:
    """The source with some values replaced by unknown names, every position unchanged."""
    data = bytearray(source)
    for start, end in spans:
        written = bytes(data[start:end])
        first = re.match(rb"[^\n]*", written)
        width = len(first[0].rstrip()) if first else 0
        if width:
            rest = re.sub(rb"[^\n]", b" ", written[width:])
            data[start:end] = b"_" + b"0" * (width - 1) + rest
    return bytes(data)


class Review:
    """Judges the matches in a set of files that were analysed together."""

    def __init__(
        self, contents: Mapping[str, bytes], grammars: Mapping[str, str], execute: Execute
    ) -> None:
        self._contents = contents
        self._grammars = grammars
        self._execute = execute
        self._programs = self._parsed(contents)

    def _parsed(self, contents: Mapping[str, bytes]) -> dict[str, Program]:
        return {path: Program(self._grammars[path], data) for path, data in contents.items()}

    def results(self, rules: Sequence[Rule]) -> list[Reviewed]:
        """What the rules find in the files, judged."""
        matches = self._execute(self._contents, [*rules, *self._argument_rules(rules)])
        plain, traced, arguments = [], [], []
        for match in matches:
            if match.rule.id.endswith(ARGUMENT):
                arguments.append(match)
            elif match.source is None:
                plain.append(match)
            else:
                traced.append(match)
        found = [r for m in plain if (r := self._pattern(m)) is not None]
        found += self._settled(traced)
        found += self._through_helpers(arguments, rules)
        return found

    def _argument_rules(self, rules: Sequence[Rule]) -> list[Rule]:
        """Following a value into functions is costly, so only where that can lead anywhere."""
        chosen = tuple(rules)
        helpers: dict[str, frozenset[str]] = {}
        for path, content in self._contents.items():
            language = "python" if self._grammars[path] == "python" else "javascript"
            traced = [r for r in followed(chosen) if language in r.languages]
            if not any(r.prefilter and r.prefilter.search(content) for r in traced):
                continue
            called = self._programs[path].helpers(sink_names(chosen, language))
            if called:
                helpers[path] = called
        return argument_rules(chosen, helpers)

    def _pattern(self, match: Match) -> Reviewed | None:
        if match.rule.kind == "sql":
            statement = match.names.get("$BUILT") or match.names.get("$Q")
            made = self._programs[match.path].statement(statement) if statement else None
            if made is Statement.FIXED:
                return None
            if made is Statement.NAMES:
                return Reviewed(match, certain=False)
        return Reviewed(match, certain=True)

    # -- flows inside one function -------------------------------------------

    def _settled(self, matches: list[Match]) -> list[Reviewed]:
        """Every flow that is not refuted, including those behind a judged one."""
        accepted: dict[tuple[object, ...], Reviewed] = {}
        contents = dict(self._contents)
        programs = self._programs
        for _ in range(_MAX_ROUNDS):
            cuts: dict[str, set[Span]] = {}
            again: dict[str, dict[str, Rule]] = {}
            for match in matches:
                judgement = programs[match.path].judge(_flow(match, contents[match.path]))
                if judgement.verdict is not Verdict.REFUTED:
                    certain = judgement.verdict is Verdict.PROVEN
                    accepted.setdefault(
                        match.key, Reviewed(match, certain=certain, note=judgement.reason)
                    )
                if judgement.cut:
                    cuts.setdefault(match.path, set()).update(judgement.cut)
                    again.setdefault(match.path, {})[match.rule.id] = match.rule
            if not cuts:
                break
            contents |= {p: _blanked(contents[p], sorted(cuts[p])) for p in cuts}
            programs = {**programs, **self._parsed({p: contents[p] for p in cuts})}
            wanted = {i: r for rules in again.values() for i, r in rules.items()}
            rerun = self._execute({p: contents[p] for p in sorted(cuts)}, list(wanted.values()))
            matches = [m for m in rerun if m.rule.id in again[m.path] and m.source is not None]
        return list(accepted.values())

    # -- flows through a function of the same file ---------------------------

    def _through_helpers(self, handed: list[Match], rules: Sequence[Rule]) -> list[Reviewed]:
        calls = [(m, called) for m in handed if (called := self._parameter(m)) is not None]
        if not calls:
            return []
        files = {m.path: self._contents[m.path] for m, _ in calls}
        fired = {m.rule.languages for m, _ in calls}
        inside = parameter_rules(tuple(r for r in rules if r.languages in fired))
        reaching: dict[tuple[str, int], list[Reviewed]] = {}
        for result in self._settled(self._execute(files, inside)):
            node = self._programs[result.match.path].node(result.match.source or (0, 0))
            reaching.setdefault((result.match.path, node.start_byte), []).append(result)
        originals = {r.id: r for r in rules}
        found = []
        for match, (name, parameter) in calls:
            for result in reaching.get((match.path, parameter.start_byte), ()):
                rule = originals[result.match.rule.id.removesuffix(PARAMETER)]
                flow = _flow(match, self._contents[match.path], rule.kind)
                if self._programs[match.path].judge_call(flow).verdict is Verdict.REFUTED:
                    continue
                inner = result.match
                if self._programs[match.path].is_stored_upload(flow.source, inner.sink or (0, 0)):
                    continue
                whole = Match(
                    path=match.path,
                    rule=rule,
                    lines=inner.lines,
                    names=inner.names,
                    source=match.source,
                    via=(*match.via, *((match.sink,) if match.sink else ()), *inner.via),
                    sink=inner.sink,
                    steps=(*match.steps, *inner.steps),
                )
                note = f"the value passes through the function {name}"
                found.append(Reviewed(whole, certain=False, note=note))
        return found

    def _parameter(self, match: Match) -> tuple[str, Node] | None:
        """Name of the called function and its parameter that receives the value."""
        if match.sink is None or "$CALLEE" not in match.names:
            return None
        program = self._programs[match.path]
        name = program.excerpt(match.names["$CALLEE"])
        argument = program.node(match.sink)
        for call in t.ancestors(argument):
            called = t.path_of(t.callee(call)) if call.type in t.CALLS else None
            if called is None or called[-1] != name:
                continue
            given = t.arguments(call)
            index = next(
                (
                    i
                    for i, a in enumerate(given)
                    if a.start_byte <= argument.start_byte < a.end_byte
                ),
                None,
            )
            if index is None or any("splat" in a.type or "spread" in a.type for a in given[:index]):
                return None
            keyword = (
                t.text(t.field(given[index], "name")) if "keyword" in given[index].type else ""
            )
            function = _local_function(program, name, call, of_object=len(called) > 1)
            if function is None:
                return None
            accepted = [p for p in parameters(function) if p.name not in ("self", "cls")]
            if keyword:
                chosen = [p for p in accepted if p.name == keyword]
            else:
                chosen = accepted[index : index + 1]
            if not chosen:
                return None
            node = chosen[0].node
            named = next((n for n in t.walk(node) if t.text(n) == chosen[0].name), node)
            return name, named
        return None


def _flow(match: Match, content: bytes, kind: str | None = None) -> Flow:
    assert match.source is not None and match.sink is not None
    names = {k: content[a:b].decode("utf-8", "replace") for k, (a, b) in match.names.items()}
    return Flow(match.source, match.via, match.sink, kind or match.rule.kind, names)


def _local_function(program: Program, name: str, call: Node, *, of_object: bool) -> Node | None:
    """The definition a call by name or on ``self`` leads to, if this file has exactly one."""
    found = []
    for function in program.scope.functions():
        if t.name_of(function) != name:
            continue
        owner = next((a for a in t.ancestors(function) if a.type in _SCOPES), None)
        in_class = owner is not None and owner.type in _CLASSES
        if in_class is of_object and (not in_class or owner in list(t.ancestors(call))):
            found.append(function)
    return found[0] if len(found) == 1 else None


_CLASSES = frozenset({"class_definition", "class_declaration", "class"})
_SCOPES = _CLASSES | t.FUNCTIONS

__all__ = ["Execute", "Match", "Review", "Reviewed"]
