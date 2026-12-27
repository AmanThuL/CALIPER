"""Safe access to git.

The analysed repository is untrusted, its ``.git`` included. Git is always run without a
shell, with hooks, fsmonitor and every transport disabled, ignoring replacement objects
and grafts, and refs are validated before they reach a command line so that none can be
read as an option. Callers that diff must pass ``--no-ext-diff --no-textconv``; blob
contents are read with ``cat-file`` which applies no filters.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import threading
import weakref
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from caliper.errors import GitError
from caliper.ingest.content_cache import ContentCache

_SAFE_CONFIG = (
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.untrackedCache=false",
    "core.splitIndex=false",
    "core.quotePath=false",
    "core.pager=cat",
    "log.showSignature=false",
    "protocol.ext.allow=never",
)
# Inherited when Caliper runs inside a git hook; they would redirect every command.
_STRIPPED_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_LITERAL_PATHSPECS",
)
_HARDENED_ENV = {
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
    "LC_ALL": "C.UTF-8",
    "GIT_PAGER": "cat",
    # Judge the objects that are pushed, not local substitutes for them.
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_GRAFT_FILE": os.devnull,
    # A missing object would start a fetch, and with it commands named in .git/config.
    # Git before 2.45 does not know the first variable. The second one lists the only
    # protocols allowed (there is none called "none") and overrides protocol.*.allow.
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": "none",
}
_PARTIAL_CLONE = r"^(remote\..*\.promisor|extensions\.partialclone)$"
_PARTIAL_CLONE_HINT = (
    "this is a partial clone and Caliper never fetches: clone without --filter, or run "
    "`git fetch --refetch --no-filter` first"
)
_MISSING_OBJECT = re.compile(
    rb"promisor|lazy fetch|unable to read|bad object|missing blob|could not fetch|"
    rb"transport '[^']*' not allowed"
)
REGULAR_MODES = frozenset({"100644", "100755"})
SYMLINK_MODE = "120000"
SUBMODULE_MODE = "160000"
LINK_MODES = frozenset({SYMLINK_MODE, SUBMODULE_MODE})
# Larger objects are data files, which are read once if at all.
_MAX_CACHED_BLOB = 2_000_000


def git_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_ENV}
    env.update(_HARDENED_ENV)
    env.update(extra or {})
    return env


def validate_ref(ref: str) -> str:
    """Reject refs that could be parsed as options or revision ranges."""
    if not ref or len(ref) > 1024:
        raise GitError(f"invalid git ref: {ref!r}")
    if (
        ref.startswith("-")
        or ".." in ref
        or ":" in ref
        or any(c.isspace() or c == "\0" for c in ref)
    ):
        raise GitError(f"invalid git ref: {ref!r}")
    return ref


def check_tree_path(path: str) -> str:
    """Reject tree entry names that would escape a checkout directory."""
    parts = path.split("/")
    if path.startswith("/") or "\0" in path or any(p in ("", ".", "..") for p in parts):
        raise GitError(f"unsafe path in repository: {path!r}")
    if any(p.lower() == ".git" for p in parts):
        raise GitError(f"unsafe path in repository: {path!r}")
    return path


@dataclass(frozen=True)
class TreeEntry:
    mode: str
    type: str
    oid: str
    path: str

    @property
    def is_regular(self) -> bool:
        return self.mode in REGULAR_MODES


def _names(oid: str, data: bytes) -> bool:
    """Whether ``oid`` is the id of a blob with this content. ``cat-file`` does not check."""
    digest = hashlib.sha256() if len(oid) == 64 else hashlib.sha1(usedforsecurity=False)
    digest.update(b"blob %d\0" % len(data))
    digest.update(data)
    return digest.hexdigest() == oid


class _BatchReader:
    """A persistent ``git cat-file --batch`` process. Thread safe."""

    def __init__(self, argv: list[str], env: dict[str, str]) -> None:
        self._argv = argv
        self._env = env
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None

    def read(self, oid: str) -> bytes | None:
        with self._lock:
            if self._proc is None:
                self._proc = subprocess.Popen(
                    self._argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=self._env,
                )
            stdin, stdout = self._proc.stdin, self._proc.stdout
            assert stdin is not None and stdout is not None
            try:
                stdin.write(oid.encode("ascii") + b"\n")
                stdin.flush()
                header = stdout.readline().split()
                if len(header) == 2 and header[1] == b"missing":
                    return None
                if len(header) != 3:
                    self._shutdown()
                    raise GitError(f"unexpected git cat-file output for {oid}")
                size = int(header[2])
                data = stdout.read(size + 1)
            except (OSError, ValueError) as exc:
                self._shutdown()
                raise GitError(f"git cat-file failed: {exc}") from exc
            if len(data) != size + 1:
                self._shutdown()
                raise GitError("git cat-file ended unexpectedly")
            return data[:-1]

    def _shutdown(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                stream.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    def close(self) -> None:
        with self._lock:
            self._shutdown()


class GitRepo:
    """A non-bare git repository, addressed by any path inside it."""

    def __init__(self, path: Path | str, cache: ContentCache | None = None) -> None:
        """With a ``cache``, blobs are read from the object store once."""
        self._cache = cache
        start = Path(path)
        if not start.is_dir():
            raise GitError(f"not a directory: {start}")
        self.root = start.resolve()
        top = self.output("rev-parse", "--show-toplevel").decode("utf-8", "surrogateescape")
        self.root = Path(top.rstrip("\n")).resolve()
        self.object_format = (
            self.output("rev-parse", "--show-object-format").decode("ascii").strip()
        )
        self._reader = _BatchReader(self._argv("cat-file", "--batch"), git_env())
        weakref.finalize(self, self._reader.close)

    def _argv(self, *args: str) -> list[str]:
        argv = ["git", "--no-pager", "-C", str(self.root)]
        for item in _SAFE_CONFIG:
            argv += ["-c", item]
        return [*argv, *args]

    def run(
        self,
        *args: str,
        input_data: bytes | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = True,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[bytes]:
        """Run git in the repository. Put untrusted paths after ``--``."""
        try:
            result = subprocess.run(
                self._argv(*args),
                input=input_data if input_data is not None else b"",
                capture_output=True,
                env=git_env(env),
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise GitError("git executable not found") from exc
        except subprocess.TimeoutExpired as exc:
            raise GitError(f"git {args[0]} timed out after {timeout:.0f}s") from exc
        if check and result.returncode != 0:
            detail = result.stderr.decode("utf-8", "replace").strip()[:2000]
            if _MISSING_OBJECT.search(result.stderr) and self.is_partial_clone():
                detail = f"{_PARTIAL_CLONE_HINT} ({detail})"
            raise GitError(f"git {args[0]} failed ({result.returncode}): {detail}")
        return result

    def output(
        self,
        *args: str,
        input_data: bytes | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float = 120.0,
    ) -> bytes:
        return self.run(*args, input_data=input_data, env=env, timeout=timeout).stdout

    def resolve_commit(self, ref: str) -> str:
        """Full commit id of a ref."""
        validate_ref(ref)
        result = self.run(
            "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}", check=False
        )
        if result.returncode != 0:
            raise GitError(f"unknown git ref: {ref!r}")
        return result.stdout.decode("ascii").strip()

    def merge_base(self, first: str, second: str) -> str:
        result = self.run(
            "merge-base", self.resolve_commit(first), self.resolve_commit(second), check=False
        )
        if result.returncode != 0:
            raise GitError(
                f"no merge base between {first!r} and {second!r} "
                "(unrelated histories, or a shallow clone: fetch more history)"
            )
        return result.stdout.decode("ascii").strip()

    def tree_entries(self, treeish: str) -> list[TreeEntry]:
        """All non-directory entries of a commit or tree, recursively."""
        validate_ref(treeish)
        output = self.output("ls-tree", "-r", "-z", "--full-tree", "--end-of-options", treeish)
        entries = []
        for record in output.split(b"\0"):
            if not record:
                continue
            meta, _, name = record.partition(b"\t")
            mode, kind, oid = meta.decode("ascii").split()
            path = check_tree_path(name.decode("utf-8", "surrogateescape"))
            entries.append(TreeEntry(mode, kind, oid, path))
        return entries

    def is_partial_clone(self) -> bool:
        found = self.run("config", "--name-only", "--get-regexp", _PARTIAL_CLONE, check=False)
        return found.returncode == 0

    def missing_object(self, oid: str, path: str | None = None) -> GitError:
        """The error to raise when a needed blob is not in the repository."""
        what = f"object {oid}" + (f" for {path!r}" if path else "")
        why = f": {_PARTIAL_CLONE_HINT}" if self.is_partial_clone() else ""
        return GitError(f"{what} is missing from the repository{why}")

    def is_clean(self) -> bool:
        """Whether index and worktree equal ``HEAD`` and no untracked file exists.

        ``git status`` runs the clean filters named in the repository's configuration on
        files whose timestamps changed, so every configured filter is blanked.
        """
        listed = self.run(
            "config", "--name-only", "-z", "--get-regexp", r"^filter\.", check=False
        ).stdout
        names = {n.decode("utf-8", "surrogateescape") for n in listed.split(b"\0") if n}
        env = {"GIT_CONFIG_COUNT": str(len(names))}
        for index, name in enumerate(sorted(names)):
            env[f"GIT_CONFIG_KEY_{index}"] = name
            # An empty `required` is false, and an empty command is no command.
            env[f"GIT_CONFIG_VALUE_{index}"] = ""
        status = self.output(
            "status",
            "--porcelain",
            "-z",
            "--untracked-files=normal",
            "--ignore-submodules=dirty",  # looking inside would use the submodule's own config
            env=env,
        )
        return not status

    def read_blob(self, oid: str) -> bytes | None:
        if self._cache is None:
            return self._read_object(oid)
        data = self._cache.find(("blob", oid))
        if data is None:
            data = self._read_object(oid)
            if data is not None and len(data) <= _MAX_CACHED_BLOB and _names(oid, data):
                self._cache.keep(("blob", oid), data, len(data))
        return data

    def _read_object(self, oid: str) -> bytes | None:
        try:
            data = self._reader.read(oid)
        except GitError as exc:
            # In a partial clone git gives up on a missing object instead of saying so.
            if self.is_partial_clone():
                raise self.missing_object(oid) from exc
            raise
        if data is None and self.is_partial_clone():
            # Newer git prints "<oid> missing" under GIT_NO_LAZY_FETCH=1 instead of aborting.
            raise self.missing_object(oid)
        return data

    def read_blobs(self, oids: Iterable[str]) -> dict[str, bytes]:
        """Contents of the blobs that exist, read through one git process."""
        found: dict[str, bytes] = {}
        for oid in oids:
            if oid not in found and (data := self.read_blob(oid)) is not None:
                found[oid] = data
        return found

    def git_path(self, name: str) -> Path:
        """Resolve a path inside the git directory (worktree and submodule aware)."""
        out = self.output("rev-parse", "--git-path", name).decode("utf-8", "surrogateescape")
        path = Path(out.rstrip("\n"))
        return path if path.is_absolute() else self.root / path

    def close(self) -> None:
        self._reader.close()
