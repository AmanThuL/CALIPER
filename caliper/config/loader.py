"""Load configuration from the shipped defaults and from a repository tree."""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, Protocol

import yaml
from pydantic import BaseModel, ValidationError

from caliper.config.models import ArchContract, Languages, Policy
from caliper.errors import ConfigError

POLICY_PATHS = ("caliper.policy.yaml", ".caliper/policy.yaml")
CONTRACT_PATHS = ("caliper.arch.yaml", ".caliper/arch.yaml")
MAX_CONFIG_BYTES = 1_000_000
YAML_ERRORS = (yaml.YAMLError, ValueError, LookupError, AttributeError, RecursionError)
"""What ``yaml.safe_load`` raises on bad input: besides its own errors, those of the
constructors, for example for the date 2020-13-45 or ``!!bool maybe``."""

# Mappings whose key set is defined by the shipped defaults.
_CLOSED_MAPPINGS = frozenset({("rules",), ("engines",), ("include_tests",)})


class ConfigSource(Protocol):
    """A tree configuration files are read from; every ingest snapshot is one."""

    def files(self) -> list[str]:
        """POSIX paths of the files."""
        ...

    def read(self, path: str) -> bytes | None:
        """Contents, or None when ``path`` is not a file."""
        ...


def data_path(name: str) -> Path:
    """Path of a file shipped in ``config/`` (wheel: ``caliper/_data/config``)."""
    package = Path(__file__).resolve().parent.parent
    for directory in (package / "_data" / "config", package.parent / "config"):
        candidate = directory / name
        if candidate.exists():
            return candidate
    raise ConfigError(f"shipped configuration file not found: {name}")


def _parse_yaml(data: bytes | str, source: str) -> dict[str, Any]:
    if len(data) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{source}: larger than {MAX_CONFIG_BYTES} bytes")
    try:
        document = yaml.safe_load(data)
    except YAML_ERRORS as exc:
        raise ConfigError(f"{source}: invalid YAML: {exc}") from exc
    if document is None:
        return {}
    if not isinstance(document, dict):
        raise ConfigError(f"{source}: top level must be a mapping")
    return document


def _validate[M: BaseModel](model: type[M], document: Mapping[str, Any], source: str) -> M:
    try:
        return model.model_validate(document)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or '<root>'}: {e['msg']}" for e in exc.errors()
        )
        raise ConfigError(f"{source}: {problems}") from exc


def deep_merge(
    base: Mapping[str, Any], override: Mapping[str, Any], _path: tuple[str, ...] = ()
) -> dict[str, Any]:
    """Merge mappings recursively. Scalars and lists in ``override`` replace ``base``.

    Keys of ``rules``, ``engines`` and ``include_tests`` must already exist in ``base``,
    so a misspelt name is rejected instead of being ignored.
    """
    merged = copy.deepcopy(dict(base))
    for key, value in override.items():
        here = (*_path, str(key))
        current = merged.get(key)
        if _path in _CLOSED_MAPPINGS and key not in merged:
            raise ConfigError(f"unknown key: {'.'.join(here)}")
        if isinstance(current, dict) and isinstance(value, Mapping):
            merged[key] = deep_merge(current, value, here)
        elif isinstance(current, dict) and value is None:
            continue
        else:
            merged[key] = copy.deepcopy(value)
    return merged


@cache
def _default_policy_document() -> dict[str, Any]:
    path = data_path("policy.yaml")
    return _parse_yaml(path.read_bytes(), str(path))


@cache
def load_default_policy() -> Policy:
    return _validate(Policy, _default_policy_document(), "built-in policy.yaml")


def parse_policy(data: bytes | str, source: str) -> Policy:
    """Validate a repository policy file merged over the built-in defaults."""
    override = _parse_yaml(data, source)
    try:
        merged = deep_merge(_default_policy_document(), override)
    except ConfigError as exc:
        raise ConfigError(f"{source}: {exc}") from exc
    return _validate(Policy, merged, source)


def parse_contract(data: bytes | str, source: str) -> ArchContract:
    return _validate(ArchContract, _parse_yaml(data, source), source)


def parse_languages(data: bytes | str, source: str) -> Languages:
    return _validate(Languages, _parse_yaml(data, source), source)


@cache
def _default_languages() -> Languages:
    path = data_path("languages.yaml")
    return parse_languages(path.read_bytes(), str(path))


def load_languages(policy: Policy | None = None) -> Languages:
    """Shipped language profiles with the policy's per-language threshold overrides."""
    languages = _default_languages()
    if policy is None or not policy.languages:
        return languages
    if unknown := sorted(set(policy.languages) - set(languages.languages)):
        raise ConfigError(f"policy overrides unknown language(s): {', '.join(unknown)}")
    profiles = dict(languages.languages)
    for key, override in policy.languages.items():
        thresholds = profiles[key].thresholds.model_copy(
            update=override.model_dump(exclude_none=True)
        )
        profiles[key] = profiles[key].model_copy(update={"thresholds": thresholds})
    return languages.model_copy(update={"languages": profiles})


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class LoadedPolicy:
    policy: Policy
    path: str | None
    """Repository-relative (or ``--policy``) path, None when only defaults apply."""
    digest: str


@dataclass(frozen=True)
class LoadedContract:
    contract: ArchContract
    path: str
    digest: str


def _find(
    snapshot: ConfigSource, candidates: tuple[str, ...], kind: str
) -> tuple[str, bytes] | None:
    present = set(snapshot.files())
    found = [c for c in candidates if c in present]
    if len(found) > 1:
        raise ConfigError(f"ambiguous {kind}: both {' and '.join(found)} exist")
    if not found:
        return None
    data = snapshot.read(found[0])
    if data is None:
        raise ConfigError(f"cannot read {kind} {found[0]}")
    return found[0], data


def _read_file(path: Path) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc


def load_policy(snapshot: ConfigSource | None = None, *, path: Path | None = None) -> LoadedPolicy:
    """Effective policy from an explicit file, else the snapshot, else the defaults."""
    if path is not None:
        data = _read_file(path)
        return LoadedPolicy(parse_policy(data, str(path)), str(path), _digest(data))
    found = _find(snapshot, POLICY_PATHS, "policy") if snapshot is not None else None
    if found is None:
        data = data_path("policy.yaml").read_bytes()
        return LoadedPolicy(load_default_policy(), None, _digest(data))
    name, data = found
    return LoadedPolicy(parse_policy(data, name), name, _digest(data))


def load_contract(
    snapshot: ConfigSource | None = None, *, path: Path | None = None
) -> LoadedContract | None:
    """Architecture contract from an explicit file or the snapshot, None if neither."""
    if path is not None:
        data = _read_file(path)
        return LoadedContract(parse_contract(data, str(path)), str(path), _digest(data))
    found = _find(snapshot, CONTRACT_PATHS, "architecture contract") if snapshot else None
    if found is None:
        return None
    name, data = found
    return LoadedContract(parse_contract(data, name), name, _digest(data))
