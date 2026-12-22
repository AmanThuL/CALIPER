"""Secret detection: verification, suppression of placeholders, redaction."""

from __future__ import annotations

import base64

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from caliper.engines.secrets import Level, SecretsEngine, redact, scan_text


def data_of(result):
    assert result.data is not None, result.detail
    return result.data


def one(path: str, text: str):
    issues = scan_text(path, text)
    assert len(issues) == 1, issues
    return issues[0]


@pytest.mark.parametrize("prefix", ["ghp", "gho", "ghu", "ghs", "ghr", "npm"])
def test_checksummed_token_is_verified_and_critical(fake, prefix):
    issue = one("app/settings.py", f'TOKEN = "{fake.checksummed(prefix)}"\n')
    assert (issue.level, issue.proof, issue.cwe) == (Level.CRITICAL, "verified-secret", 798)


@pytest.mark.parametrize("prefix", ["ghp", "npm"])
def test_wrong_checksum_is_only_high(fake, prefix):
    token = fake.checksummed(prefix)
    broken = token[:-1] + ("a" if token[-1] != "a" else "b")
    issue = one("app/settings.py", f'TOKEN = "{broken}"\n')
    assert (issue.level, issue.proof) == (Level.HIGH, "pattern")


@pytest.mark.parametrize("label", ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"])
def test_parsing_private_key_is_verified(fake, label):
    issue = one("deploy/key.pem", fake.pem(label))
    assert (issue.level, issue.proof, issue.line) == (Level.CRITICAL, "verified-secret", 1)


def test_private_key_inside_string_literals_is_verified(fake):
    escaped = fake.pem().replace("\n", "\\n")
    assert one("sa.json", f'{{"private_key": "{escaped}"}}\n').level is Level.CRITICAL
    pieces = "".join(f'    "{line}\\n"\n' for line in fake.pem().splitlines())
    assert one("keys.py", f"KEY = (\n{pieces})\n").level is Level.CRITICAL


def test_unencrypted_openssh_key_is_verified(fake):
    blob = b"openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none" + b"\x01" * 90
    issue = one("id", fake.pem("OPENSSH PRIVATE KEY", data=blob))
    assert issue.proof == "verified-secret"


def test_encrypted_or_unparseable_key_is_not_verified(fake):
    encrypted = one("k.pem", fake.pem("ENCRYPTED PRIVATE KEY"))
    garbage = one("k.pem", fake.pem(data=bytes(range(100))))
    assert [(i.level, i.proof) for i in (encrypted, garbage)] == [(Level.HIGH, "pattern")] * 2


@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN PRIVATE KEY-----\n<your key here>\n-----END PRIVATE KEY-----\n",
        'BEGIN = "-----BEGIN PRIVATE KEY-----"\nEND = "-----END PRIVATE KEY-----"\n',
        'token = "' + "ghp_" + "x" * 36 + '"\n',
        'aws = "' + "AKIA" + 'IOSFODNN7EXAMPLE"\n',
        'password = "changeme"\n',
        'password = os.environ["DB_PASSWORD"]\n',
        'token_url = "https://auth.example.com/oauth/token"\n',
        'password_error = "Password is required"\n',
        "url = 'postgres://app:secret@localhost/db'\n",
        'api_key = "${API_KEY}"\n',
    ],
)
def test_placeholders_and_references_are_not_reported(text):
    assert scan_text("app/config.py", text) == []


def test_provider_prefix_without_checksum_is_high(fake):
    key = "AKIA" + fake.random(16, alphabet="BCDFGHJKLMNPQRSTUVWXYZ234567")
    issue = one("main.tf", f'access_key = "{key}"\n')
    assert (issue.rule, issue.level, issue.proof) == ("aws-access-key-id", Level.HIGH, "pattern")


def test_keyword_assignments_are_high_in_code_and_medium_in_documents(fake):
    value = fake.random(24, seed=7)
    assert one("app/db.py", f'DB_PASSWORD = "{value}"\n').level is Level.HIGH
    assert one(".env", f"DB_PASSWORD={value}\n").level is Level.HIGH
    assert one("docs/setup.md", f'password = "{value}"\n').level is Level.MEDIUM
    url = f"DATABASE = 'postgres://app:{value}@db.internal.corp/app'\n"
    assert one("app/db.py", url).rule == "url-password"


@settings(max_examples=60, deadline=None)
@given(
    seed=st.integers(0, 10_000),
    kind=st.sampled_from(["ghp", "npm", "password", "pem"]),
    before=st.text(alphabet="abc =#\n", max_size=40),
)
def test_values_never_appear_in_results(fake, seed, kind, before):
    if kind == "pem":
        value = fake.pem(seed=seed)
        secret = value.splitlines()[1]
        text = before + "\n" + value
    else:
        secret = fake.random(32, seed) if kind == "password" else fake.checksummed(kind, seed)
        text = f'{before}\nservice_password = "{secret}"\n'
    issues = scan_text("app/x.py", text)
    assert issues == scan_text("app/x.py", text)
    assert secret not in repr(issues)
    assert secret not in redact(text)


def test_redact_keeps_ordinary_code():
    line = "rows = db.execute(query, (user_id,))"
    assert redact(line) == line


def test_engine_scans_every_text_file_and_skips_binaries(tree, fake):
    token = fake.checksummed("ghp")
    ctx = tree(
        {
            "Makefile": f"release:\n\tGH_TOKEN={token} gh release create\n",
            "notes/utf16.txt": token.encode("utf-16"),
            "img.bin": b"\x00\x01" + token.encode(),
            "node_modules/x/index.js": f'const t = "{token}";\n',
        }
    )
    result = SecretsEngine().run(ctx)
    assert result.status.value == "ok"
    assert sorted(i.path for i in data_of(result).issues) == ["Makefile", "notes/utf16.txt"]
    assert token not in repr(result.data)


def test_engine_baseline_holds_base_side_results(pull_request, fake):
    token = fake.checksummed("ghp")
    ctx = pull_request(
        {"a.py": f'A = "{token}"\n'}, {"a.py": f'A = "{token}"\nB = 2\n', "b.py": "x = 1\n"}
    )
    data = data_of(SecretsEngine().run(ctx))
    assert data.baseline is not None
    assert [i.digest for i in data.baseline] == [i.digest for i in data.issues]


def test_engine_reports_nothing_to_scan_as_skipped(tree):
    assert SecretsEngine().run(tree({"vendor/a.py": "x = 1\n"})).status.value == "skipped"


def test_unreadable_file_is_a_failure(tree, monkeypatch):
    ctx = tree({"a.py": "x = 1\n"})
    monkeypatch.setattr(ctx.head, "read", lambda path: None)
    assert SecretsEngine().run(ctx).status.value == "crashed"


def test_pypi_macaroon_is_verified(fake):
    def packet(kind: int, value: bytes) -> bytes:
        return bytes([kind, len(value)]) + value

    body = (
        b"\x02"
        + packet(1, b"pypi.org")
        + packet(2, fake.random(36).encode())
        + b"\x00"
        + packet(6, bytes(range(32)))
    )
    token = "pypi-" + base64.urlsafe_b64encode(body).decode().rstrip("=")
    assert one(".pypirc", f"password = {token}\n").proof == "verified-secret"


@pytest.mark.parametrize(
    "text",
    [
        "azure.keyvault.secrets: [azure-keyvault-secrets]\n",
        "google.cloud.secretmanager: [google-cloud-secret-manager]\n",
        "secrets: {name: app-secrets-v2}\n",
        "secretName: my-app-secret-v2\n",
        "secret_ref: projects/123456/secrets/db-password-2\n",
        "api_token: config/secrets/prod2.yml\n",
        "password_policy: django.contrib.auth.hashers.PBKDF2PasswordHasher\n",
        "credential: azure-identity@1.15.0\n",
        "secrets_manager: ^2.45.1\n",
        "token: oauth2-client-credentials\n",
        "password: https://vault.internal.corp/v1/secret/data/app1\n",
        "password: *default_password_2\n",
        "secret: !vault |\n",
        'PASSWORD = "md5$zjIiKM8EiyfXEGiexlQRw4$a59a82cf344546e7bc09cb5f2246370a"\n',
        'token_hash = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"\n',
        'password = "Enter your password to continue"\n',
        "password: Contrase\u00f1a\n",
        'secret_regex = r"^(?=.*[0-9]).{8,}$"\n',
    ],
)
def test_names_references_and_hashes_are_not_secrets(text):
    assert scan_text("config/settings.yaml", text) == []


def test_lock_files_are_searched_for_provider_formats_only(fake):
    token = fake.checksummed("ghp")
    text = f'"tokenizer-secret": "{fake.random(24, seed=2)}",\n"resolved": "{token}"\n'
    assert [i.rule for i in scan_text("web/package-lock.json", text)] == ["github-token"]


@pytest.mark.parametrize(
    "value",
    ["p4ssw0rd-is-g00d!", "Zx9#kLm2$pQr", "a06b9f3e-c462-4ffa-9e87-a1c2d3e4f5a6", "s3cr3t_K3y_9fQ"],
)
def test_secret_shaped_values_are_still_reported(value):
    assert one("config/app.yaml", f"password: {value}\n").level is Level.HIGH


def test_tests_hold_heuristic_results_to_medium_but_not_live_tokens(fake):
    value = fake.random(24, seed=7)
    assert one("tests/settings.py", f'PASSWORD = "{value}"\n').level is Level.MEDIUM
    assert one("pkg/testdata/server.key", fake.pem()).level is Level.HIGH
    assert one("tests/api.py", f'T = "{fake.checksummed("ghp")}"\n').level is Level.CRITICAL
