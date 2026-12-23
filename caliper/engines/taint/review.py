"""From raw matches of the pattern engine to results that are worth reporting."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from caliper.engines.taint import tree as t
from caliper.engines.taint.flows import Flow, Program, Span, Statement, Verdict
from caliper.engines.taint.rules import (
    ARGUMENT,
    PARAMETER,
    RESULT,
    Rule,
    argument_rules,
    followed,
    parameter_rules,
    result_rules,
    sink_names,
)
from caliper.engines.taint.scope import Parameter
from caliper.engines.taint.summary import matched

# The engine reports one flow per sink. Each round hides the ones that were judged, so that
# another value that reaches the same sink comes to light.
_MAX_ROUNDS = 8
_CROWDED = "more values reach this place than were followed"
# How many functions a value is followed through after the first.
_MAX_CALLS = 3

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
        self._giving: dict[str, frozenset[str]] = {}
        """Functions of each file that return request data of their own accord."""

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
            taking, giving = self._programs[path].helpers(sink_names(chosen, language))
            if taking:
                helpers[path] = taking
            if giving:
                self._giving[path] = giving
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
        for remaining in reversed(range(_MAX_ROUNDS)):
            cuts: dict[str, set[Span]] = {}
            again: dict[str, dict[str, Rule]] = {}
            for match in matches:
                judgement = programs[match.path].judge(_flow(match, contents[match.path]))
                if judgement.verdict is not Verdict.REFUTED:
                    certain = judgement.verdict is Verdict.PROVEN
                    accepted.setdefault(
                        match.key, Reviewed(match, certain=certain, note=judgement.reason)
                    )
                elif judgement.cut and not remaining:
                    # Another value may be behind this one, and nothing will look there.
                    accepted.setdefault(match.key, Reviewed(match, certain=False, note=_CROWDED))
                if judgement.cut:
                    cuts.setdefault(match.path, set()).update(judgement.cut)
                    again.setdefault(match.path, {})[match.rule.id] = match.rule
            if not cuts or not remaining:
                break
            contents |= {p: _blanked(contents[p], sorted(cuts[p])) for p in cuts}
            programs = {**programs, **self._parsed({p: contents[p] for p in cuts})}
            wanted = {i: r for rules in again.values() for i, r in rules.items()}
            rerun = self._execute({p: contents[p] for p in sorted(cuts)}, list(wanted.values()))
            matches = [m for m in rerun if m.rule.id in again[m.path] and m.source is not None]
        return list(accepted.values())

    # -- flows through a function of the same file ---------------------------

    def _through_helpers(self, handed: list[Match], rules: Sequence[Rule]) -> list[Reviewed]:
        calls = [call for m in handed for call in self._received(m)]
        entered = frozenset(c.match.path for c in calls)
        giving = {path: set(names) for path, names in self._giving.items()}
        for call in calls:
            returned = self._programs[call.match.path].summaries("").returned(call.function)
            if call.parameter.name in returned.keywords:
                giving.setdefault(call.match.path, set()).add(call.name)
        if not entered and not giving:
            return []
        chosen = tuple(rules)
        derived = [replace(r, paths=entered) for r in parameter_rules(chosen)]
        derived += result_rules(chosen, {p: frozenset(n) for p, n in giving.items()})
        files = {path: self._contents[path] for path in sorted(entered | giving.keys())}
        settled = self._settled(self._execute(files, derived))
        inside = [r for r in settled if r.match.rule.id.endswith(PARAMETER)]
        results = [r for r in settled if r.match.rule.id.endswith(RESULT)]
        return self._inside(inside, calls, rules) + self._results(results, calls, rules)

    def _inside(
        self, settled: list[Reviewed], calls: list[_Handed], rules: Sequence[Rule]
    ) -> list[Reviewed]:
        """Request data that a function takes to a sink."""
        reaching: dict[Place, list[Reviewed]] = {}
        for result in settled:
            program = self._programs[result.match.path]
            node = program.node(result.match.source or (0, 0))
            if node.type == "object_pattern" and result.match.via:
                node = program.node(result.match.via[0])  # the name it was unpacked to
            reaching.setdefault((result.match.path, node.start_byte), []).append(result)
        originals = {r.id: r for r in rules}
        found: dict[tuple[object, ...], Reviewed] = {}
        for call in calls:
            match, program = call.match, self._programs[call.match.path]
            for result, direct in self._ends(call, reaching):
                rule = originals[result.match.rule.id.removesuffix(PARAMETER)]
                flow = _flow(match, self._contents[match.path], rule.kind)
                if program.judge_call(flow).verdict is Verdict.REFUTED:
                    continue
                inner = result.match
                if program.is_stored_upload(flow.source, inner.sink or (0, 0)):
                    continue
                if direct and (keys := program.entries(flow, call.argument)):
                    inward = _flow(inner, self._contents[match.path])
                    entry = _entry(call.parameter)
                    if entry not in keys if entry else not program.takes_entry(inward, keys):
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
                note = f"the value passes through the function {call.name}"
                found.setdefault(whole.key, Reviewed(whole, certain=False, note=note))
        return list(found.values())

    def _ends(
        self, call: _Handed, reaching: Mapping[Place, list[Reviewed]]
    ) -> Iterator[tuple[Reviewed, bool]]:
        """Flows from the receiving parameter, also through further functions, and whether they
        start in the called function itself."""
        path = call.match.path
        program = self._programs[path]
        start = _place(path, call.parameter)
        for result in reaching.get(start, ()):
            yield result, True
        seen = {start}
        pending = [(call.function, call.parameter, True)]
        for _ in range(_MAX_CALLS):
            following = []
            for function, parameter, unchanged in pending:
                for own, target, receiving, same in program.summaries("").handed_on(function):
                    place = _place(path, receiving)
                    if _place(path, own) != _place(path, parameter) or place in seen:
                        continue
                    seen.add(place)
                    following.append((target, receiving, unchanged and same))
                    for result in reaching.get(place, ()):
                        # What another function put in front of a URL is not on the trace.
                        if result.match.rule.kind != "url" or (unchanged and same):
                            yield result, False
            pending = following

    def _results(
        self, settled: list[Reviewed], calls: list[_Handed], rules: Sequence[Rule]
    ) -> list[Reviewed]:
        """Request data that a function gives back."""
        originals = {r.id: r for r in rules}
        found = []
        for result in settled:
            match, program = result.match, self._programs[result.match.path]
            rule = originals[match.rule.id.removesuffix(RESULT)]
            source = t.inner(program.node(match.source or (0, 0)))
            function = program.summaries(rule.kind).called(source)
            if function is None:
                continue
            entry = program.entry_used(_flow(match, self._contents[match.path]))
            returned = program.summaries(rule.kind).returned(function, entry)
            if not returned.request and not any(
                c.match.path == match.path
                and t.same(c.call, source)
                and c.parameter.name in returned.keywords
                # Of an upload, the path is what the middleware chose.
                and not (rule.kind == "path" and program.is_upload(c.match.source or (0, 0)))
                and program.judge_call(
                    _flow(c.match, self._contents[match.path], rule.kind)
                ).verdict
                is not Verdict.REFUTED
                for c in calls
            ):
                continue
            note = f"the value comes from the function {t.call_name(source)}"
            # A change to what the function returns is a change to the flow.
            inside = [
                (r.start_point[0] + 1, r.end_point[0] + 1)
                for r in sorted(t.results(function), key=lambda r: r.start_byte)
            ]
            whole = replace(match, rule=rule, steps=(*match.steps[:1], *inside, *match.steps[1:]))
            found.append(Reviewed(whole, certain=False, note=note))
        return found

    def _received(self, match: Match) -> list[_Handed]:
        """The parameters of a local function that receive the value of a call."""
        if match.sink is None or "$CALLEE" not in match.names:
            return []
        program = self._programs[match.path]
        name = program.excerpt(match.names["$CALLEE"])
        if (found := program.call_of(match.sink, name)) is None:
            return []
        call, given = found
        if (function := program.summaries("").called(call)) is None:
            return []
        return [
            _Handed(match, name, call, given, function, parameter)
            for argument, slot in matched(call, function)
            if t.same(argument, given)
            for parameter in slot
        ]


Place = tuple[str, int]


def _place(path: str, parameter: Parameter) -> Place:
    """Where the name of a parameter is written."""
    names = (n for n in t.walk(parameter.node) if t.text(n) == parameter.name)
    return path, next(names, parameter.node).start_byte


def _entry(parameter: Parameter) -> str:
    """``src`` for the parameter ``source`` of ``({ src: source }) => ...``."""
    for node in t.walk(parameter.node):
        if t.text(node) != parameter.name or node.type not in _UNPACKED:
            continue
        holder = node.parent
        if holder is not None and holder.type == "object_assignment_pattern":
            holder = holder.parent
        if holder is not None and holder.type == "pair_pattern":
            return t.text(t.field(holder, "key"))
        return parameter.name if holder is not None and holder.type == "object_pattern" else ""
    return ""


_UNPACKED = frozenset({"identifier", "shorthand_property_identifier_pattern"})


@dataclass(frozen=True)
class _Handed:
    """Request data in an argument of a call to a function of the same file."""

    match: Match
    name: str
    call: Node
    argument: Node
    function: Node
    parameter: Parameter


def _flow(match: Match, content: bytes, kind: str | None = None) -> Flow:
    assert match.source is not None and match.sink is not None
    names = {k: content[a:b].decode("utf-8", "replace") for k, (a, b) in match.names.items()}
    return Flow(match.source, match.via, match.sink, kind or match.rule.kind, names)


__all__ = ["Execute", "Match", "Review", "Reviewed"]
