"""Import-to-distribution mapping and the look-alike check."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from caliper.registry.names import (
    Tracked,
    affinity,
    find_environment,
    first_party_modules,
    import_data,
    npm_package_of,
    popular_modules,
)
from caliper.registry.typosquat import distance, find_suspect, popular_names

WORDS = st.text("abcde-", max_size=8)


@given(WORDS, WORDS)
def test_distance_is_symmetric_and_zero_only_for_equal_names(a: str, b: str) -> None:
    assert distance(a, b, 8) == distance(b, a, 8)
    assert (distance(a, b, 8) == 0) == (a == b)


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [("requests", "reqeusts", 1), ("flask", "flsk", 1), ("django", "djangoo", 1), ("ab", "cd", 2)],
)
def test_distance_counts_transpositions_once(a: str, b: str, expected: int) -> None:
    assert distance(a, b, 3) == expected


@pytest.mark.parametrize(
    ("name", "ecosystem", "popular"),
    [("reqeusts", "pypi", "requests"), ("expres", "npm", "express"), ("lodahs", "npm", "lodash")],
)
def test_lookalikes_are_suspects(name: str, ecosystem: str, popular: str) -> None:
    suspect = find_suspect(name, ecosystem)
    assert suspect is not None
    assert suspect.popular == popular


@pytest.mark.parametrize(
    ("name", "ecosystem"),
    [
        ("requests", "pypi"),  # itself popular
        ("abc", "pypi"),  # too short to mean anything
        ("psycopg", "pypi"),  # successor family of psycopg2
        ("@babel/cor", "npm"),  # only the scope owner can publish there
        ("completely-unrelated-thing", "pypi"),
    ],
)
def test_noise_is_suppressed(name: str, ecosystem: str) -> None:
    assert find_suspect(name, ecosystem) is None


def test_popular_lists_are_usable() -> None:
    for ecosystem in ("pypi", "npm"):
        assert len(popular_names(ecosystem)) >= 4000


@pytest.mark.parametrize(
    ("module", "distribution"),
    [("cv2", "opencv-python"), ("yaml", "pyyaml"), ("sklearn", "scikit-learn"),
     ("google.cloud.storage", "google-cloud-storage"), ("PIL", "pillow")],
)  # fmt: skip
def test_curated_modules_map_to_their_distribution(module: str, distribution: str) -> None:
    assert distribution in import_data().distributions_for(module)


def test_popular_distributions_record_their_modules() -> None:
    known = popular_modules()
    assert "kiota_abstractions" in known.by_distribution["microsoft-kiota-abstractions"]
    assert "attr" in known.modules


@pytest.mark.parametrize(
    ("module", "distribution", "related"),
    [("discord", "discord-py", True), ("git", "gitpython", True), ("magic", "python-magic", True),
     ("numpy", "requests", False)],
)  # fmt: skip
def test_name_affinity(module: str, distribution: str, related: bool) -> None:
    assert affinity(module, distribution) is related


@pytest.mark.parametrize(
    ("specifier", "package"),
    [
        ("react", "react"),
        ("lodash/fp", "lodash"),
        ("@scope/name/sub", "@scope/name"),
        ("./local", None),
        ("node:fs", None),
        ("#internal", None),
        ("virtual:thing", None),
        ("@only-scope", None),
    ],
)
def test_bare_specifiers(specifier: str, package: str | None) -> None:
    assert npm_package_of(specifier) == package


def test_first_party_names_cover_directories_and_modules() -> None:
    names = first_party_modules(["src/pkg/mod.py", "tools/run.py", "README.md"])
    assert {"src", "pkg", "mod", "tools", "run"} <= names
    assert "README" not in names


def install(root, distribution: str, top: str) -> None:
    site = root / "lib" / "python3.13" / "site-packages"
    info = site / f"{distribution}-1.0.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(f"Name: {distribution}\n")
    (info / "RECORD").write_text(f"{top}/__init__.py,,\n{distribution}-1.0.dist-info/RECORD,,\n")
    (site / top).mkdir()
    (site / top / "__init__.py").write_text("raise SystemExit('never imported')\n")


def test_installed_metadata_is_read_without_importing(tmp_path) -> None:
    install(tmp_path / ".venv", "Vendor_Kit", "vk")
    env = find_environment(None, Tracked(tmp_path, []))
    assert env is not None
    assert env.python_version == "3.13"
    assert env.modules["vk"] == {"vendor-kit"}
    assert env.has_module("vk")
    assert not env.has_module("other")


def test_a_committed_environment_is_not_believed(tmp_path) -> None:
    install(tmp_path / ".venv", "kit", "kit")
    tracked = [".venv/lib/python3.13/site-packages/kit/__init__.py"]
    assert find_environment(None, Tracked(tmp_path, tracked)) is None
