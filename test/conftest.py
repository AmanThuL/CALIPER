"""Shared fixtures: throwaway git repositories, isolated from the user's git setup."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

_DEFAULT_DATE = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _isolated_git(monkeypatch: pytest.MonkeyPatch) -> None:
    """No user or system git config (signing, autocrlf, hooks) and no inherited GIT_*."""
    for name in list(os.environ):
        if name.startswith("GIT_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


class RepoBuilder:
    """A git repository under ``path`` with deterministic authors and dates.

    ``files`` mappings take POSIX paths to str or bytes; a value of None deletes.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._commits = 0
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")

    def git(self, *args: str, env: Mapping[str, str] | None = None) -> str:
        result = subprocess.run(
            ["git", "-C", str(self.path), *args],
            capture_output=True,
            check=False,
            env={**os.environ, **(env or {})},
        )
        if result.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)}: {result.stderr.decode(errors='replace')}")
        return result.stdout.decode(errors="surrogateescape").strip()

    def write(self, path: str, content: str | bytes) -> Path:
        target = self.path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode() if isinstance(content, str) else content)
        return target

    def write_all(self, files: Mapping[str, str | bytes | None]) -> None:
        for path, content in files.items():
            if content is None:
                self.remove(path)
            else:
                self.write(path, content)

    def remove(self, path: str) -> None:
        target = self.path / path
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        else:
            target.unlink()

    def commit(
        self,
        files: Mapping[str, str | bytes | None] | None = None,
        message: str = "chore: change",
        *,
        date: datetime | None = None,
        author: str | None = None,
    ) -> str:
        """Write ``files``, stage everything and commit. Returns the commit id.

        Without ``date`` commits are one minute apart starting 2026-01-01 UTC.
        ``author`` is ``Name <email>``.
        """
        self.write_all(files or {})
        self.git("add", "-A")
        self._commits += 1
        when = date or datetime.fromtimestamp(
            _DEFAULT_DATE.timestamp() + 60 * self._commits, tz=UTC
        )
        stamp = when.isoformat()
        args = ["commit", "-q", "--allow-empty", "-m", message]
        if author:
            args.append(f"--author={author}")
        self.git(*args, env={"GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp})
        return self.git("rev-parse", "HEAD")

    def branch(self, name: str) -> None:
        """Create a branch at HEAD and switch to it."""
        self.git("checkout", "-q", "-b", name)

    def checkout(self, ref: str) -> None:
        self.git("checkout", "-q", ref)


MakeRepo = Callable[..., RepoBuilder]


@pytest.fixture
def make_repo(tmp_path: Path) -> MakeRepo:
    """``make_repo(files=None, name="repo")``: a new repository, committed if given files."""

    def factory(
        files: Mapping[str, str | bytes | None] | None = None, name: str = "repo"
    ) -> RepoBuilder:
        repo = RepoBuilder(tmp_path / name)
        if files is not None:
            repo.commit(files, "chore: initial")
        return repo

    return factory
