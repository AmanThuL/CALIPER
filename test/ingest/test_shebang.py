from __future__ import annotations

import pytest

from caliper.ingest.shebang import interpreter_of


@pytest.mark.parametrize(
    ("line", "program"),
    [
        ("/usr/bin/python3.12 -E", "python"),
        ("/usr/bin/env python3", "python"),
        ("/usr/bin/env -S uv run --script", "uv"),
        ("/usr/bin/env -S -u X python3", "python"),
        ("/usr/bin/env -S -uX --chdir /tmp A=1 python3 -u B", "python"),
        ("/usr/bin/env -iSpython3 -u", "python"),
        ("/usr/bin/env --split-string=node --unset x", "node"),
        ("/usr/bin/env -S -i -- bash", "bash"),
        ("/usr/bin/env -S", None),
        ("", None),
    ],
)
def test_interpreter_of(line: str, program: str | None) -> None:
    assert interpreter_of(f"#!{line}\nprint()\n".encode()) == program


def test_no_interpreter_without_the_line() -> None:
    assert interpreter_of(b"# /usr/bin/python3\n") is None
