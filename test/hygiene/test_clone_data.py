"""Data and declarations must match as written; logic may be renamed."""

from __future__ import annotations

import random

import pytest

from caliper.engines.clones import CloneEngine, CloneReport
from caliper.engines.logic import logic_lines
from caliper.graph.frontend import language_of, parse_module
from caliper.ingest.context import AnalysisContext

WORDS = [
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
    "juliet", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
    "sierra", "tango", "uniform", "victor", "whiskey", "xray",
]  # fmt: skip


def word(rng: random.Random) -> str:
    return rng.choice(WORDS)


def phrase(rng: random.Random) -> str:
    return " ".join(rng.sample(WORDS, 3))


# Every table takes its shape (which kind of row comes where) from a fixed generator and only
# its content from the seed. Two seeds therefore differ in literals and names alone, which
# is exactly what Type 2 normalisation throws away, while no file is periodic in itself.


def rngs(seed: int) -> tuple[random.Random, random.Random]:
    return random.Random(0), random.Random(seed)


def recipes(seed: int) -> str:
    """Constructor-call rows whose tuples differ in length."""
    shape, rng = rngs(seed)
    rows = []
    for i in range(25):
        steps = "".join(f'"{phrase(rng)}", ' for _ in range(shape.randint(1, 4)))
        avoid = f', "{phrase(rng)}"' if shape.random() < 0.5 else ""
        rows.append(
            f'        "{word(rng).upper()}-{i}": _r(\n'
            f'            "{word(rng)}", "{phrase(rng)}", "{phrase(rng)}", ({steps}){avoid}\n'
            "        ),\n"
        )
    return "RECIPES = MappingProxyType(\n    {\n" + "".join(rows) + "    }\n)\n"


def rows_with_enums(seed: int) -> str:
    shape, rng = rngs(seed)
    rows = [
        f'    RuleSpec("{word(rng)}-{i}", Severity.{word(rng).upper()}, "{phrase(rng)}"'
        + (f", limit=DEFAULT_{word(rng).upper()}" if shape.random() < 0.5 else "")
        + "),\n"
        for i in range(30)
    ]
    return "CATALOG = (\n" + "".join(rows) + ")\n"


def config_dict(seed: int) -> str:
    shape, rng = rngs(seed)

    def value() -> str:
        kind = shape.randrange(7)
        return [
            f'"{word(rng)}"',
            str(rng.randint(0, 999)),
            "True",
            "None",
            f'["{word(rng)}", "{word(rng)}"]',
            f'{{"{word(rng)}": {rng.randint(1, 9)}, "{word(rng)}": False}}',
            f"timedelta(seconds={rng.randint(1, 90)})",
        ][kind]

    rows = "".join(f'    "{word(rng)}_{i}": {value()},\n' for i in range(40))
    return "SETTINGS = {\n" + rows + "}\n"


TYPES = ["str", "int", "float", "bool", "list[str]", "dict[str, int]", "Path | None"]


def dataclass_fields(seed: int) -> str:
    shape, rng = rngs(seed)
    lines = []
    for i in range(30):
        default = shape.choice(["", ' = ""', " = 0", " = None", " = field(default_factory=list)"])
        lines.append(f"    {word(rng)}_{i}: {shape.choice(TYPES)}{default}\n")
    return "@dataclass\nclass Record:\n" + "".join(lines)


def enum_members(seed: int) -> str:
    shape, rng = rngs(seed)
    lines = []
    for i in range(30):
        kind = shape.randrange(4)
        value = [f'"{word(rng)}"', str(i), "auto()", f'("{word(rng)}", {i})'][kind]
        lines.append(f"    {word(rng).upper()}_{i} = {value}\n")
    return "class Kind(Enum):\n" + "".join(lines)


def orm_model(seed: int) -> str:
    shape, rng = rngs(seed)
    lines = []
    for i in range(20):
        extra = shape.choice(["", ", nullable=False", ", default=0", ", ForeignKey('t.id')"])
        kind = shape.choice(["String(40)", "Integer", "Boolean", "DateTime(timezone=True)"])
        lines.append(f"    {word(rng)}_{i} = db.Column(db.{kind}{extra})\n")
    return "class Row(db.Model):\n" + "".join(lines)


def argparse_block(seed: int) -> str:
    shape, rng = rngs(seed)
    lines = []
    for i in range(14):
        kinds = shape.sample(range(7), shape.randint(1, 3))
        options = [
            [
                f'help="{phrase(rng)}"',
                "type=int",
                "type=Path",
                f"default={rng.randint(0, 9)}",
                'action="store_true"',
                "required=True",
                'choices=("a", "b")',
            ][kind]
            for kind in kinds
        ]
        lines.append(f'    parser.add_argument("--{word(rng)}-{i}", {", ".join(options)})\n')
    return "def build(parser):\n" + "".join(lines)


def ts_object(seed: int) -> str:
    shape, rng = rngs(seed)

    def value() -> str:
        kind = shape.randrange(7)
        return [
            f'"{word(rng)}"',
            str(rng.randint(0, 999)),
            "true",
            "null",
            f'["{word(rng)}", "{word(rng)}"]',
            f'{{ {word(rng)}: {rng.randint(1, 9)}, {word(rng)}: "{word(rng)}" }}',
            "Color.RED",
        ][kind]

    entries = "".join(f"  {word(rng)}_{i}: {value()},\n" for i in range(40))
    return "export const config = {\n" + entries + "};\n"


def ts_interface(seed: int) -> str:
    shape, rng = rngs(seed)
    types = ["string", "number", "boolean[]", "Record<string, number>"]
    lines = "".join(
        f"  {word(rng)}_{i}{shape.choice(['', '?'])}: {shape.choice(types)};\n" for i in range(30)
    )
    return "export interface Options {\n" + lines + "}\n"


def jsx_markup(seed: int) -> str:
    shape, rng = rngs(seed)
    items = "".join(
        f'      <Item key="{i}" title="{phrase(rng)}" '
        + shape.choice(["", "disabled ", 'tone="warm" '])
        + f">{phrase(rng)}</Item>\n"
        for i in range(15)
    )
    return "export const Menu = () => (\n    <List>\n" + items + "    </List>\n);\n"


TABLES = [
    ("py", recipes),
    ("py", rows_with_enums),
    ("py", config_dict),
    ("py", dataclass_fields),
    ("py", enum_members),
    ("py", orm_model),
    ("py", argparse_block),
    ("ts", ts_object),
    ("ts", ts_interface),
    ("tsx", jsx_markup),
]
IDS = [build.__name__ for _, build in TABLES]


def detect(ctx: AnalysisContext) -> CloneReport:
    result = CloneEngine().run(ctx)
    assert result.ok and result.data is not None, result.detail
    return result.data


@pytest.mark.parametrize(("suffix", "build"), TABLES, ids=IDS)
def test_tables_with_different_content_are_not_clones(make_ctx, suffix, build) -> None:
    head = {f"a.{suffix}": build(1), f"b.{suffix}": build(2), f"c.{suffix}": build(3)}
    report = detect(make_ctx(head))
    assert report.pairs == []


@pytest.mark.parametrize(("suffix", "build"), TABLES, ids=IDS)
def test_a_copied_table_is_still_a_clone(make_ctx, suffix, build) -> None:
    head = {f"a.{suffix}": build(1), f"b.{suffix}": build(1)}
    report = detect(make_ctx(head))
    assert len(report.duplicated[f"a.{suffix}"]) >= build(1).count("\n") - 5


@pytest.mark.parametrize(("suffix", "build"), TABLES, ids=IDS)
def test_tables_have_next_to_no_logic_lines(suffix, build) -> None:
    path = f"a.{suffix}"
    language = language_of(path)
    assert language is not None
    source = build(1)
    logic = logic_lines(parse_module(path, source.encode(), language))
    assert len(logic) <= 1


SERVICE = """def {f}({user_id}, {repo}, {mailer}):
    {user} = {repo}.load({user_id})
    {account} = {repo}.accounts.find({user}.account_id)
    {invoice} = InvoiceBuilder({account}).build({user}, currency="{currency}")
    {repo}.session.add({invoice})
    {repo}.session.commit()
    {mailer}.send({user}.email, {invoice}.render())
    audit.log("{event}", user={user}.id, total={invoice}.total)
"""

HANDLER = """class {cls}:
    def {f}(self, {items}):
        {out} = []
        for {item} in {items}:
            if {item}.state == "{state}":
                self.{cache}.pop({item}.key, None)
                continue
            try:
                {out}.append(self.client.fetch({item}.key, timeout={timeout}))
            except TimeoutError:
                self.failed += 1
        return {out}
"""

TS_SERVICE = """export async function {f}({id}: string, {api}: Api) {{
  const {user} = await {api}.users.get({id});
  const {orders} = await {api}.orders.list({user}.id, {{ limit: {limit} }});
  {api}.metrics.record("{event}", {orders}.length);
  render({user}.name, {orders}.map(({o}) => format({o}.total, "{currency}")));
  await {api}.audit.write({user}.id, {orders});
}}
"""

PIPELINE = """def {f}({frame}):
    {frame} = {frame}.dropna(subset=["{col}"])
    {frame}["{col}"] = {frame}["{col}"].astype(float)
    {grouped} = {frame}.groupby("{key}").agg(total=("{col}", "sum"))
    {grouped} = {grouped}.sort_values("total", ascending=False).head({n})
    {grouped}.to_csv(OUTPUT / "{name}.csv", index=True)
    return {grouped}.reset_index()
"""


def renamed(template: str, seed: int) -> str:
    rng = random.Random(seed)
    fields = sorted({part.split("}")[0] for part in template.split("{")[1:]})
    values = {name: f"{word(rng)}_{name}" for name in fields if name.isidentifier()}
    if "n" in values:
        values["n"] = str(rng.randint(2, 99))
    for number in ("timeout", "limit"):
        if number in values:
            values[number] = str(rng.randint(2, 99))
    return template.format(**values)


@pytest.mark.parametrize(
    ("suffix", "template"),
    [("py", SERVICE), ("py", HANDLER), ("ts", TS_SERVICE), ("py", PIPELINE)],
    ids=["straight-line-service", "loop-handler", "ts-async", "dataframe-steps"],
)
def test_copied_logic_with_new_names_and_literals_still_matches(make_ctx, suffix, template) -> None:
    first, second = renamed(template, 1), renamed(template, 2)
    assert first != second
    report = detect(make_ctx({f"a.{suffix}": first, f"b.{suffix}": second}))
    assert len(report.duplicated[f"b.{suffix}"]) >= first.count("\n") - 2


def test_logic_next_to_a_table_is_found_without_the_table(make_ctx) -> None:
    head = {
        "a.py": recipes(1) + "\n\n" + renamed(HANDLER, 1),
        "b.py": recipes(2) + "\n\n" + renamed(HANDLER, 2),
    }
    report = detect(make_ctx(head))
    table = recipes(1).count("\n")
    assert len(report.duplicated["a.py"]) >= 10
    # A window has to be a quarter logic, so it reaches only a little way into the table.
    assert min(report.duplicated["a.py"]) > table - 8


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('_r("a", "b", steps=("c",), avoid=_NO_SUPPRESS)', False),
        ("Rule(Severity.HIGH, int, timeout=DEFAULT_TIMEOUT)", False),
        ("x: list[str] | None = field(default_factory=list)", False),
        ("FLAGS = re.I | re.M", False),
        ('table = {"a": handler_a, "b": handler_b}', False),
        ("seen = set()", False),
        ("send(user.email, body)", True),
        ('process(record.get("id"))', True),
        ("connection.commit()", True),
        ('total = frame.sum("price")', True),
        ('value = await client.get("key")', True),
        ('parser.add_argument("--x", type=int)', False),
        ("name = db.Column(db.String(40))", False),
        ('logger.info("started")', False),
        ("total = price * quantity", True),
        ("total += 1", True),
        ("names = [u.name for u in users]", True),
        ("return value", True),
        ('log(f"user {name}")', True),
    ],
)
def test_what_counts_as_a_logic_line(line: str, expected: bool) -> None:
    module = parse_module("a.py", (line + "\n").encode(), "python")
    assert bool(logic_lines(module)) is expected


def test_deeply_nested_arguments_do_not_exhaust_the_stack() -> None:
    source = "f(" + "[" * 3000 + "x" + "]" * 3000 + ")\n"
    assert logic_lines(parse_module("a.py", source.encode(), "python")) == {1}
