"""Cognitive Complexity against the worked examples of the SonarSource specification.

The examples are Java in the specification; they are translated to whichever of
Python or TypeScript keeps every structure that carries an increment.
"""

from __future__ import annotations

import pytest


def scores(parse, source: str, path: str = "mod.py") -> dict[str, int]:
    return {f.qualname: f.cognitive for f in parse(source, path).functions}


def score(parse, source: str, path: str = "mod.py", name: str = "f") -> int:
    return scores(parse, source, path)[name]


def test_sum_of_primes(parse):
    source = """
    function sumOfPrimes(max: number): number {
      let total = 0;
      OUT: for (let i = 1; i <= max; ++i) {
        for (let j = 2; j < i; ++j) {
          if (i % j == 0) {
            continue OUT;
          }
        }
        total += i;
      }
      return total;
    }
    """
    assert score(parse, source, "a.ts", "sumOfPrimes") == 7


def test_get_words(parse):
    source = """
    function getWords(n: number): string {
      switch (n) {
        case 1: return "one";
        case 2: return "a couple";
        case 3: return "a few";
        default: return "lots";
      }
    }
    """
    assert score(parse, source, "a.ts", "getWords") == 1


def test_try_catch_nesting(parse):
    source = """
    function myMethod() {
      try {
        if (condition1) {
          for (let i = 0; i < 10; i++) {
            while (condition2) { }
          }
        }
      } catch (e) {
        if (condition2) { }
      }
    }
    """
    assert score(parse, source, "a.js", "myMethod") == 9


def test_lambda_raises_nesting_without_increment(parse):
    source = """
    def my_method2():
        def r():
            if condition1:
                pass
        r()
    """
    assert score(parse, source, name="my_method2") == 2
    ts = "function m() { run(() => { if (c) {} }); }"
    assert score(parse, ts, "a.ts", "m") == 2


def test_overridden_symbol_from(parse):
    source = """
    def overriddenSymbolFrom(classType):
        if classType.isUnknown():
            return unknownMethodSymbol
        unknownFound = False
        symbols = classType.getSymbol().members().lookup(name)
        for overrideSymbol in symbols:
            if (overrideSymbol.isKind(MTH)
                    and not overrideSymbol.isStatic()):
                methodJavaSymbol = overrideSymbol
                if canOverride(methodJavaSymbol):
                    overriding = checkOverridingParameters(methodJavaSymbol, classType)
                    if overriding is None:
                        if not unknownFound:
                            unknownFound = True
                    elif overriding:
                        return methodJavaSymbol
        if unknownFound:
            return unknownMethodSymbol
        return None
    """
    assert score(parse, source, name="overriddenSymbolFrom") == 19


def test_add_version(parse):
    source = """
    def addVersion(self, entry, txn):
        ti = self._persistit.getTransactionIndex()
        while True:
            try:
                with self.lock:
                    if frst is not None:
                        if frst.getVersion() > entry.getVersion():
                            raise RollbackException()
                        if txn.isActive():
                            for e in chain(frst):
                                version = e.getVersion()
                                depends = ti.wwDependency(version, txn.getTransactionStatus(), 0)
                                if depends == TIMED_OUT:
                                    raise WWRetryException(version)
                                if (depends != 0
                                        and depends != ABORTED):
                                    raise RollbackException()
                    entry.setPrevious(frst)
                    frst = entry
                    break
            except WWRetryException as re:
                try:
                    depends = self._persistit.getTransactionIndex().wwDependency(re)
                    if (depends != 0
                            and depends != ABORTED):
                        raise RollbackException()
                except InterruptedException as ie:
                    raise PersistitInterruptedException(ie)
            except InterruptedException as ie:
                raise PersistitInterruptedException(ie)
    """
    assert score(parse, source, name="addVersion") == 35


def test_to_regexp(parse):
    source = """
    function toRegexp(antPattern: string, sep: string): string {
      const escaped = '\\\\' + sep;
      const sb = [];
      let i = antPattern.startsWith("/") || antPattern.startsWith("\\\\") ? 1 : 0;
      while (i < antPattern.length) {
        const ch = antPattern.charAt(i);
        if (SPECIAL_CHARS.indexOf(ch) != -1) {
          sb.push(ch);
        } else if (ch == '*') {
          if (i + 1 < antPattern.length && antPattern.charAt(i + 1) == '*') {
            if (i + 2 < antPattern.length && isSlash(antPattern.charAt(i + 2))) {
              i += 2;
            } else {
              i += 1;
            }
          } else {
            sb.push(escaped);
          }
        } else if (ch == '?') {
          sb.push(ch);
        } else if (isSlash(ch)) {
          sb.push(ch);
        } else {
          sb.push(ch);
        }
        i++;
      }
      return sb.join("");
    }
    """
    assert score(parse, source, "a.ts", "toRegexp") == 20


def test_python_decorator_idiom(parse):
    source = """
    def a_decorator(a, b):
        def inner(func):
            if condition:
                print(b)
            func()
        return inner

    def not_a_decorator(a, b):
        my_var = a * b
        def inner(func):
            if condition:
                print(b)
            func()
        return inner

    def decorator_generator(a):
        def generator(func):
            def decorator(func):
                if condition:
                    print(b)
                return func()
            return decorator
        return generator
    """
    found = scores(parse, source)
    assert found["a_decorator"] == 1
    assert found["not_a_decorator"] == 2
    assert found["decorator_generator"] == 1
    assert found["not_a_decorator.inner"] == 1  # relative to the function itself


def test_javascript_declarative_outer_function(parse):
    declarative = """
    function ns() {
      var foo;
      bar.myFun = function () {
        if (condition) {}
      }
    }
    """
    structural = """
    function ns() {
      var foo;
      if (condition) {}
      bar.myFun = function () {
        if (condition) {}
      }
    }
    """
    assert score(parse, declarative, "a.js", "ns") == 1
    assert score(parse, structural, "a.js", "ns") == 3


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("if a: pass", 1),
        ("if a: pass\nelse: pass", 2),
        ("if a: pass\nelif b: pass\nelif c: pass\nelse: pass", 4),
        ("if a:\n    pass\nelse:\n    if b:\n        pass", 4),
        ("if a:\n    pass\nelif b:\n    if c:\n        pass", 4),
        ("x = a and b and c", 1),
        ("x = a and b or c", 2),
        ("if a and b and c or d or e and f: pass", 4),
        ("if a and not (b and c): pass", 3),
        ("if a and (b and c): pass", 2),
        ("if a and (b or c) and d: pass", 4),
        ("x = a if b else c", 1),
        ("x = a if b else (c if d else e)", 3),
        ("for i in a: pass\nelse: pass", 2),
        ("while a:\n    if b:\n        continue\n    break", 3),
        ("x = [i for i in a if i]", 0),
        ("x = [i if i else 0 for i in a if i and i.ok]", 2),
        ("g = lambda x: 1 if x else 2", 2),
        ("g = lambda x: (lambda y: 1 if y else x)", 3),
        ("try: pass\nfinally: pass", 0),
        ("try: pass\nexcept A: pass\nexcept B: pass", 2),
        ("try:\n    if a: pass\nexcept* A:\n    if b: pass", 4),
        ("with a:\n    if b: pass", 1),
        ("match x:\n    case 1: pass\n    case 2: pass\n    case _: pass", 1),
        ("match x:\n    case 1 if a and b:\n        if c: pass", 4),
        ("return f()", 1),
        ("return g() or f() or f()", 2),
    ],
)
def test_python_cases(parse, body, expected):
    source = "def f():\n" + "".join(f"    {line}\n" for line in body.split("\n"))
    assert score(parse, source) == expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("if (a) {}", 1),
        ("if (a) b(); else if (c) d(); else e();", 3),
        ("if (a) {} else if (b) { if (c) {} } else { if (d) {} }", 7),
        ("if (a) {} else { if (b) {} }", 4),
        ("x = a && b || c && d;", 3),
        ("x = a ?? b; y = a?.b?.c;", 0),
        ("x = a ? b : c ? d : e;", 3),
        ("do { if (a) {} } while (b);", 3),
        ("for (const k in o) { for (const v of o) {} }", 3),
        ("for (;;) { break; }", 1),
        ("a: for (;;) { break a; }", 2),
        ("switch (x) { case 1: if (a) {} break; }", 3),
        ("return f();", 1),
        ("return this.f();", 0),
    ],
)
def test_ecmascript_cases(parse, body, expected):
    assert score(parse, f"function f() {{ {body} }}", "a.ts") == expected


def test_jsx_short_circuit_is_free_but_ternaries_count(parse):
    source = """
    function f({ a, b }) {
      return <div>{a && b && <p/>}{a ? <i/> : null}{a && "text"}</div>;
    }
    """
    for path in ("a.jsx", "a.tsx"):
        assert score(parse, source, path) == 2


def test_method_recursion_needs_the_receiver(parse):
    source = """
    class C:
        def walk(self, node):
            walk(node)
        def visit(self, node):
            self.visit(node)
            self.visit(node)
    """
    assert scores(parse, source) == {"C.walk": 0, "C.visit": 1}
    ts = "const go = (n) => go(n - 1); class C { m() { this.m(); } k() { k(); } }"
    assert scores(parse, ts, "a.ts") == {"go": 1, "C.m": 1, "C.k": 0}


def test_nesting_depth_and_parameters(parse):
    source = """
    class C:
        def f(self, a, /, b=1, *, c: int = 2, **kw):
            for x in a:
                if x:
                    pass
                elif b:
                    while c:
                        try:
                            pass
                        except E:
                            pass
            def g():
                if a:
                    pass
        @staticmethod
        def s(a, *args):
            with a:
                pass
    """
    by_name = {f.name: f for f in parse(source).functions}
    assert (by_name["f"].nesting, by_name["f"].params) == (4, 4)
    assert (by_name["g"].nesting, by_name["g"].params) == (1, 0)
    assert (by_name["s"].nesting, by_name["s"].params) == (0, 2)
    ts = "function f(this: A, {a}, b = 1, ...c) { if (a) {} else if (b) { for (;;) {} } }"
    f = parse(ts, "a.ts").functions[0]
    assert (f.nesting, f.params) == (2, 3)
    assert parse("const g = x => x;", "a.js").functions[0].params == 1


_FIVE_IFS = "if (a) { if (b) { if (c) { if (d) { if (e) {} } } } }"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (f"function f(xs) {{ xs.forEach(x => {{ {_FIVE_IFS} }}); }}", {"f": 5}),
        (f"function f(xs) {{ xs.map(function (x) {{ {_FIVE_IFS} }}); }}", {"f": 5}),
        # An inline function continues the depth of the statements around it.
        ("function f(xs) { if (a) { xs.forEach(x => { for (;;) {} }); } }", {"f": 2}),
        ("function f(xs) { if (a) { run(() => run(() => { if (b) {} })); } if (c) {} }", {"f": 2}),
        # Named nested functions are reported themselves and keep their own depth.
        ("function f() { if (a) { const g = () => { if (b) {} }; } }", {"f": 1, "f.g": 1}),
        ("function f() { if (a) { o.on = function () { if (b) {} }; } }", {"f": 1, "f.o.on": 1}),
        (f"app.get('/', () => {{ xs.forEach(x => {{ {_FIVE_IFS} }}); }});", {"app.get.<callback>": 5}),
        (f"if (z) {{ it('t', () => {{ {_FIVE_IFS} }}); }}", {"it.<callback>": 5}),
    ],
)  # fmt: skip
def test_nesting_includes_inline_callbacks(parse, source, expected):
    assert {f.qualname: f.nesting for f in parse(source, "a.ts").functions} == expected


def test_python_lambdas_do_not_reset_the_nesting_depth(parse):
    source = """
    def f(xs):
        if xs:
            for x in xs:
                sorted(x, key=lambda v: v if v else 0)
                if x:
                    pass

        def g():
            if xs:
                pass
    """
    assert {f.qualname: f.nesting for f in parse(source).functions} == {"f": 3, "f.g": 1}
