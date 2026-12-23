"""Secrets that only a name next to them gives away, and text that merely looks alike."""

from __future__ import annotations

import time

import pytest

from caliper.core.credentials import find, hide, hider

# Assembled at run time: this file must not trip a secret scanner itself.
SECRET = "-".join(("hunter2", "Xk93qLmZ81"))


@pytest.mark.parametrize(
    "text",
    [
        "API_KEY={} python -m pytest || true",
        "env CI=1 DB_PASSWORD='{}' vitest run",
        'DB_PASSWORD="{} and more" vitest run',
        'bash -c "export TOKEN={}; make test"',
        "docker run -e API_KEY={} image",
        "pytest --password={} -q",
        "pytest --api-key {}",
        "curl -u bob:{} https://host.invalid",
        "curl -H 'Authorization: Bearer {}' https://host.invalid",
        'assert password == "{}"',
        "if ('{}' === user.password) return;",
        'if os.environ.get("API_TOKEN") != "{}":',
        'password = f"{}"',
        "password = '''{}'''",
        'monkeypatch.setenv("API_KEY", "{}")',
        'assert login("bob", "{}")',
        'expect(await signIn("bob", "x")).toBe("{}")',
    ],
)
def test_named_secrets_are_hidden(text: str) -> None:
    hidden = hide(text.replace("{}", SECRET))
    assert SECRET not in hidden
    assert hidden.replace("[REDACTED]", "{}") == text.replace("{} and more", "{}")
    assert hide(hidden) == hidden


@pytest.mark.parametrize(
    "text",
    [
        'if token == "function" or token.type === "sha256":',
        "Client(API_KEY=API_KEY, TOKEN=token)",
        "TOKENIZERS_PARALLELISM=false MAX_TOKENS=100000 pytest --max-tokens=100000",
        "API_KEY=$API_KEY TOKEN=${{ secrets.TOKEN }} pytest",
        "GOOGLE_APPLICATION_CREDENTIALS=./ci/key.json PASSWORD_HASH=abc123def pytest",
        "docker login --password-stdin registry2.invalid",
        "use --token to authenticate; --password is deprecated since 2.0",
        'assert login("alice", "wrong-password") == "invalid-credentials"',
        'expect(field.type).toBe("password")',
        'fields = ["password", "first-name", "address2"]',
        'tokenize("x1+y2*z3-w4")',
        "docker run -u 1000:1000 image && curl -u 1000:1000 host",
    ],
)
def test_ordinary_code_and_commands_stay_readable(text: str) -> None:
    assert hide(text) == text


def test_a_secret_is_hidden_where_nothing_names_it() -> None:
    known = find(f'assert login("bob", "{SECRET}"); password == "wrong"; token = "sha-256"')
    assert known == {SECRET}
    clean = hider(known)
    assert clean(f"returns early when p == '{SECRET}'") == "returns early when p == '[REDACTED]'"
    assert clean(f"when p == '{SECRET[:12]}...") == "when p == '[REDACTED]..."
    for text in (f"x{SECRET}1", "hunter2", "when p == 'hunting...", "wrong"):
        assert clean(text) == text
    assert hider(())("text") == "text"


def test_hostile_text_takes_linear_time() -> None:
    started = time.process_time()
    for unit in ("--token ", "login(", '"a', "TOKEN=", "curl -u ", "password", "a:", "'aaaa'"):
        text = unit * (100_000 // len(unit))
        hide(text)
        hider({SECRET})(text)
    assert time.process_time() - started < 20
