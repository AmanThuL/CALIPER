"""Secret detection: verification, suppression of placeholders, redaction."""

from __future__ import annotations

import base64
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from caliper.engines import secrets
from caliper.engines.secrets import Level, SecretsEngine, redact, scan_bytes, scan_text
from caliper.ingest.context import build_pr_context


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


def test_engine_scans_every_file(tree, fake):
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
    assert sorted(i.path for i in data_of(result).issues) == [
        "Makefile",
        "img.bin",
        "node_modules/x/index.js",
        "notes/utf16.txt",
    ]
    assert data_of(result).files == ["Makefile", "img.bin", "notes/utf16.txt"]
    assert token not in repr(result.data)


def test_engine_baseline_holds_base_side_results(pull_request, fake):
    token = fake.checksummed("ghp")
    ctx = pull_request(
        {"a.py": f'A = "{token}"\n'}, {"a.py": f'A = "{token}"\nB = 2\n', "b.py": "x = 1\n"}
    )
    data = data_of(SecretsEngine().run(ctx))
    assert data.baseline is not None
    assert [i.digest for i in data.baseline] == [i.digest for i in data.issues]


def test_token_as_target_of_a_new_link_is_verified(make_repo, fake):
    repo = make_repo({"README": "x\n", "data": "x\n"})
    token = fake.checksummed("ghp")
    (repo.path / "note").symlink_to(token)
    (repo.path / "plain").symlink_to("data")
    repo.commit({}, "feat: links")
    issues = data_of(SecretsEngine().run(build_pr_context(repo.path, "HEAD~1", "HEAD"))).issues
    assert [(i.path, i.level, i.introduced) for i in issues] == [("note", Level.CRITICAL, True)]
    assert token not in repr(issues)


def test_engine_reports_nothing_to_scan_as_skipped(tree):
    assert SecretsEngine().run(tree({})).status.value == "skipped"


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


def test_translations_routes_and_references_are_not_secrets():
    # The names are filled in here so that this file does not look like a finding itself.
    for path, text in (
        (
            "locales/ja.json",
            '{"forgot{0}": "\u30d1\u30b9\u30ef\u30fc\u30c9\u3092\u304a\u5fd8\u308c\u3067\u3059\u304b\uff1f"}',
        ),
        (
            "src/texts.ts",
            'const zh = { {0}: "\u5bc6\u7801\u957f\u5ea6\u4e0d\u80fd\u5c11\u4e8e8\u4e2a\u5b57\u7b26" };',
        ),
        ("src/i18n/de.ts", 'export default { {0}: "Pflichtfeld!123" };'),
        ("deploy.yaml", "token_ref: 9fceb02d0ae598e95dc970b74767f19372d61af8\n"),
        ("src/routes.ts", "const {0}Route = 'auth/reset-password/:id?';"),
        ("src/flow.py", '{0}_NOT_CHANGED = "__**password_not_changed**__"'),
        ("src/http.ts", "const authKeyKind = 'x-api-key;q=0.9';"),
    ):
        assert scan_text(path, text.replace("{0}", "password")) == [], path


def test_examples_and_documentation_comments_only_warn(fake):
    text = f'SECRET_KEY = "{fake.random(24, seed=3)}"\n'
    comment = f'/**\n * "access_token": "{fake.random(24, seed=3)}"\n */\n'
    assert one("examples/shop/config.py", text).level is Level.MEDIUM
    assert one("src/auth/github.js", comment).level is Level.MEDIUM
    assert one("src/config.py", text).level is Level.HIGH


def test_annotated_and_escaped_assignments_are_seen(fake):
    value = fake.random(24, seed=3)
    for path, text in (
        ("app/db.py", f'def connect(password: str = "{value}"): ...\n'),
        ("app/db.ts", f"const token: string | null = '{value}';\n"),
        ("n.ipynb", f'{{"source": ["password = \\"{value}\\"\\n"]}}'),
    ):
        issue = one(path, text)
        assert (issue.rule, issue.level) == ("credential-assignment", Level.HIGH)
        assert value not in redact(text)


# -- verified formats, whatever surrounds them -------------------------------


@pytest.mark.parametrize(
    "encode",
    [
        lambda t: b"# \0\n" + t.encode(),
        lambda t: t.encode("utf-16-le"),
        lambda t: t.encode("utf-16-be"),
        lambda t: t.encode("utf-16"),
        lambda t: t.encode("utf-32"),
        lambda t: t.encode("utf-32-be"),
        lambda t: b"\xff\xfe" + t.encode(),  # the mark of an encoding that is not used
        lambda t: bytes(range(256)) + t.encode() + b"\0\x01",
    ],
    ids=["nul", "utf16le", "utf16be", "utf16", "utf32", "utf32be", "wrong-bom", "binary"],
)
def test_encoding_does_not_hide_verified_secrets(fake, encode):
    for text in (f"GH={fake.checksummed('ghp')}\n", fake.pem()):
        (issue,) = scan_bytes(".env", encode(text))
        assert (issue.level, issue.proof) == (Level.CRITICAL, "verified-secret")


def test_binary_noise_gives_no_unverified_results(fake):
    data = b"\x00\x01\x02" + f'password = "{fake.random(24)}" AKIA{"B" * 16}'.encode()
    assert scan_bytes("a.bin", data) == []


@pytest.mark.parametrize("prefix", ["# ", "// ", " * ", "+", "> ", "    //", "-- "])
def test_key_block_in_a_comment_or_patch_is_verified(fake, prefix):
    # Enough seeds for lines that start with the base64 digits `+` and `/`.
    for seed in range(40):
        text = "".join(f"{prefix}{line}\n" for line in fake.pem(seed=seed).splitlines())
        assert one("deploy/notes.cfg", text).proof == "verified-secret", (prefix, seed)


def test_oversized_file_is_searched_for_verified_formats(tree, fake):
    token = fake.checksummed("ghp")
    padding = "x " * (secrets.MAX_SCAN_BYTES // 2)
    ctx = tree(
        {"data.json": f'{{"a": "{token}", "password": "{fake.random(24)}", "p": "{padding}"}}'}
    )
    data = data_of(SecretsEngine().run(ctx))
    assert [i.rule for i in data.issues] == ["github-token"]
    assert token not in repr(data)
    assert [(n.code, n.path) for n in ctx.notes] == [("SECRETS_LARGE_FILE", "data.json")]


def test_excluded_paths_are_searched_for_verified_formats(tree, fake):
    password = f'password = "{fake.random(24)}"\n'
    ctx = tree(
        {
            "build/c.env": f"GH={fake.checksummed('ghp')}\n{password}",
            "vendor/pkg/server.key": fake.pem(),
        }
    )
    data = data_of(SecretsEngine().run(ctx))
    # Packages bring the key pairs of their own tests: worth a look, not a block.
    found = [(i.path, i.rule, i.level) for i in data.issues]
    assert found == [
        ("build/c.env", "github-token", Level.CRITICAL),
        ("vendor/pkg/server.key", "private-key", Level.HIGH),
    ]
    assert data.files == []


@pytest.mark.parametrize(
    "template",
    [
        'S = "x\\n{0}"\n',
        'S = "\\x0a{0}"\n',
        "u = 'https://x.invalid/?t%3D{0}&a=1'\n",
        'T = "{1}" "{2}"\n',
        'T = ("{1}"\n     "{2}")\n',
        'const t = "{1}" + "{2}";\n',
        "const t = ['{1}', '{2}'].join('');\n",
        '{{"source": ["t = \\"{1}\\" + \\"{2}\\"\\n"]}}\n',
    ],
)
@pytest.mark.parametrize("prefix", ["ghp", "npm"])
def test_escapes_and_split_literals_do_not_hide_a_token(fake, template, prefix):
    token = fake.checksummed(prefix)
    text = template.format(token, token[:15], token[15:])
    issue = one("app/config.py", text)
    assert (issue.level, issue.proof) == (Level.CRITICAL, "verified-secret")
    assert token[15:] not in repr(issue)


def test_split_values_need_the_right_checksum(fake):
    token = fake.checksummed("ghp")
    broken = token[:-1] + ("a" if token[-1] != "a" else "b")
    assert scan_text("a.py", f'T = "{broken[:15]}" + "{broken[15:]}"\n') == []
    assert scan_text("a.py", '["ghp_", "' + "a1B2" * 9 + '"]') == []


def test_adjacent_tokens_are_told_apart(fake):
    first, second = fake.checksummed("ghp", 1), fake.checksummed("ghp", 2)
    assert len(scan_text("a.py", f'T = ["{first}", "{second}"]\n')) == 2


def test_filler_with_a_computed_checksum_is_a_placeholder(fake):
    assert scan_text("a.py", f'T = "{fake.checksummed("ghp", body="a" * 30)}"\n') == []


@pytest.mark.parametrize("path", ["tests/a.key", "examples/tls/server.key", "docs/tls.md"])
def test_key_pairs_of_tests_and_examples_need_a_look_but_do_not_block(fake, path):
    issue = one(path, fake.pem())
    assert (issue.level, issue.proof) == (Level.HIGH, "verified-secret")


def test_scan_time_does_not_grow_with_hostile_repetition(fake):
    begin = "-----BEGIN PRIVATE KEY-----"
    end = begin.replace("BEGIN", "END")
    hostile = (
        (begin + "\n") * 40_000,
        (begin + '"' + " " * 900 + "x" + end) * 2_000,
        begin + '"' + " " * 19_000 + "x" + end,
        " ".join(f"AKIA{fake.random(16, i, 'BCDFGHJKLMNPQRST2345')}" for i in range(30_000)),
        ('ghp_"' + " " * 500) * 5_000,
        "pypi-AgE" + '"+"A' * 200_000,
    )
    started = time.process_time()
    for text in hostile:
        assert len(scan_text("a.txt", text)) <= secrets._MAX_MATCHES
        redact(text)
    # Seconds of CPU; the quadratic versions of these needed minutes.
    assert time.process_time() - started < 20


# -- names and history -------------------------------------------------------


def test_token_in_a_file_name_is_introduced_by_the_change(pull_request, svd, fake):
    token = fake.checksummed("ghp")
    ctx = pull_request({"a.txt": "x\n"}, {"a.txt": None, f"{token}.txt": "x\n"})
    result = svd(ctx, SecretsEngine())
    assert [f.rule_id for f in result.findings] == ["SVD-005"]
    kept = pull_request({f"{token}.txt": "x\n"}, {f"{token}.txt": "y\n"})
    assert svd(kept, SecretsEngine()).findings == []


def _history(make_repo, *steps, base=None):
    repo = make_repo(base or {"README": "x\n"})
    start = repo.git("rev-parse", "HEAD")
    for step in steps:
        repo.commit(step)
    return repo, build_pr_context(repo.path, start, "HEAD")


def test_secret_removed_by_a_later_commit_needs_review(make_repo, svd, fake):
    token = fake.checksummed("ghp")
    repo, ctx = _history(make_repo, {"c.env": f"GH={token}\n"}, {"c.env": "GH=\n"})
    (finding,) = svd(ctx, SecretsEngine()).findings
    assert (finding.rule_id, finding.path) == ("SVD-002", "c.env")
    assert repo.git("rev-parse", "HEAD~1")[:12] in finding.message
    assert token not in finding.model_dump_json()

    _, still_there = _history(
        lambda files: make_repo(files, name="kept"), {"c.env": f"GH={token}\n"}, {"b.py": "y = 1\n"}
    )
    assert [f.rule_id for f in svd(still_there, SecretsEngine()).findings] == ["SVD-005"]


def test_history_ignores_values_the_base_already_had(make_repo, svd, fake):
    line = f"GH={fake.checksummed('ghp')}\n"
    _, ctx = _history(
        make_repo, {"b.env": line}, {"b.env": None, "c.py": "x = 1\n"}, base={"a.env": line}
    )
    assert svd(ctx, SecretsEngine()).findings == []


def test_worktree_removal_of_a_committed_secret_is_seen(make_repo, svd, fake):
    repo = make_repo({"README": "x\n"})
    start = repo.git("rev-parse", "HEAD")
    repo.commit({"c.env": fake.pem()})
    repo.write("c.env", "\n")
    ctx = build_pr_context(repo.path, start, None)
    assert [f.rule_id for f in svd(ctx, SecretsEngine()).findings] == ["SVD-002"]


def test_running_out_of_time_is_a_timeout(make_repo, monkeypatch, fake):
    _, ctx = _history(make_repo, {"c.env": f"GH={fake.checksummed('ghp')}\n"}, {"c.env": "x\n"})
    ticks = iter(range(0, 10_000, 45))
    monkeypatch.setattr(secrets.time, "monotonic", lambda: next(ticks))
    assert SecretsEngine().run(ctx).status.value == "timeout"
