"""Engine protocol and safe subprocess execution.

Engines run Caliper's own configuration against untrusted code: no shell, a timeout,
bounded output, and tools are never picked up from the analysed repository.
"""

from __future__ import annotations

import contextlib
import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from caliper.schema.v1_1 import EngineStatus

if TYPE_CHECKING:
    from caliper.ingest.context import AnalysisContext

__all__ = [
    "Engine",
    "EngineResult",
    "EngineStatus",
    "ProcResult",
    "engine_home",
    "find_tool",
    "run_process",
]

DEFAULT_OUTPUT_CAP = 64 * 1024 * 1024
_ENGINE_DIR_ENV = "CALIPER_ENGINE_DIR"
_STRIPPED_ENV = ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "NODE_OPTIONS", "NODE_PATH")


@dataclass
class EngineResult[T]:
    """Outcome of one engine run. ``data`` is None unless ``status`` is OK."""

    engine: str
    version: str | None = None
    status: EngineStatus = EngineStatus.OK
    detail: str = ""
    duration_ms: int = 0
    data: T | None = None

    @property
    def ok(self) -> bool:
        return self.status is EngineStatus.OK


class Engine[T](Protocol):
    name: str

    def run(self, ctx: AnalysisContext) -> EngineResult[T]:
        """Analyse the context. Must not raise; report failures in the result."""
        ...


@dataclass(frozen=True)
class ProcResult:
    argv: tuple[str, ...]
    returncode: int | None
    """None when the process was not started, timed out or exceeded the output cap."""
    stdout: bytes
    stderr: bytes
    duration_ms: int
    timed_out: bool = False
    truncated: bool = False
    """Output exceeded the cap; the process was killed and the output must not be used."""
    missing: bool = False
    """The executable does not exist."""

    @property
    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    @property
    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", "replace")

    @property
    def failure_status(self) -> EngineStatus | None:
        """Status for a run whose output is unusable, None if the process completed.

        The exit code is tool specific and has to be checked by the engine.
        """
        if self.missing:
            return EngineStatus.MISSING
        if self.timed_out:
            return EngineStatus.TIMEOUT
        if self.truncated or self.returncode is None or self.returncode < 0:
            return EngineStatus.CRASHED
        return None


def _absolute_path_entries() -> list[str]:
    return [
        p for p in os.environ.get("PATH", os.defpath).split(os.pathsep) if Path(p).is_absolute()
    ]


def _tool_env(extra: Mapping[str, str] | None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_ENV}
    # Wrappers such as semgrep look up their helpers on PATH.
    env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), *_absolute_path_entries()])
    env.update(
        NO_COLOR="1",
        PYTHONSAFEPATH="1",  # never import modules from the analysed tree
        PYTHONDONTWRITEBYTECODE="1",
        SEMGREP_SEND_METRICS="off",
        SEMGREP_ENABLE_VERSION_CHECK="0",
    )
    env.update(extra or {})
    return env


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)


def run_process(
    argv: Sequence[str | os.PathLike[str]],
    cwd: Path,
    timeout: float,
    *,
    env: Mapping[str, str] | None = None,
    input_data: bytes | None = None,
    max_output_bytes: int = DEFAULT_OUTPUT_CAP,
) -> ProcResult:
    """Run a command in its own process group and never raise for its failures.

    On timeout or when stdout plus stderr exceed ``max_output_bytes`` the whole group
    is killed. ``env`` adds to the sanitised environment.
    """
    command = tuple(os.fspath(a) for a in argv)
    started = time.monotonic()
    deadline = started + timeout

    def elapsed() -> int:
        return int((time.monotonic() - started) * 1000)

    if not Path(cwd).is_dir():
        return ProcResult(command, None, b"", f"no such directory: {cwd}".encode(), 0)
    with tempfile.TemporaryFile() as stdin:
        stdin.write(input_data or b"")
        stdin.seek(0)
        try:
            proc = subprocess.Popen(
                command,
                cwd=cwd,
                env=_tool_env(env),
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            return ProcResult(command, None, b"", str(exc).encode(), elapsed(), missing=True)
        except OSError as exc:
            return ProcResult(command, None, b"", str(exc).encode(), elapsed())

    assert proc.stdout is not None and proc.stderr is not None
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    timed_out = truncated = False
    total = 0
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            exited_at: float | None = None
            while selector.get_map() and not truncated:
                now = time.monotonic()
                if now >= deadline:
                    timed_out = True
                    break
                events = selector.select(min(deadline - now, 0.05))
                for key, _ in events:
                    chunk = os.read(key.fd, 1 << 16)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(chunk)
                    if total > max_output_bytes:
                        truncated = True
                        break
                    buffers[key.data] += chunk
                if not events and proc.poll() is not None:
                    # A background grandchild may keep the pipes open forever.
                    exited_at = exited_at or now
                    if now - exited_at > 0.5:
                        break
        if not timed_out and not truncated:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        _kill_group(proc)
        proc.stdout.close()
        proc.stderr.close()
        proc.wait()
    return ProcResult(
        command,
        None if timed_out or truncated else proc.returncode,
        bytes(buffers["stdout"]),
        bytes(buffers["stderr"]),
        elapsed(),
        timed_out=timed_out,
        truncated=truncated,
    )


def engine_home() -> Path:
    """Directory for downloaded engines and offline indexes (``bin/``, ``cache/``).

    ``$CALIPER_ENGINE_DIR``, else ``engine/`` of a source checkout, else the user cache.
    Never inside the analysed repository unless that is Caliper's own checkout.
    """
    if configured := os.environ.get(_ENGINE_DIR_ENV):
        return Path(configured).expanduser().resolve()
    checkout = Path(__file__).resolve().parents[2]
    if (checkout / "pyproject.toml").is_file() and (checkout / "caliper").is_dir():
        return checkout / "engine"
    cache = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(cache) / "caliper" / "engine"


def find_tool(name: str, *, exclude_under: Path | None = None) -> Path | None:
    """Locate an executable in ``engine/bin``, Caliper's own environment, then PATH.

    Pass the analysed repository as ``exclude_under`` so a PATH entry inside it (its
    virtualenv or ``node_modules``) cannot supply a tool.
    """
    for directory in (engine_home() / "bin", Path(sys.executable).parent):
        candidate = directory / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    excluded = exclude_under.resolve() if exclude_under else None
    entries = [
        p
        for p in _absolute_path_entries()
        if excluded is None or not Path(p).resolve().is_relative_to(excluded)
    ]
    found = shutil.which(name, path=os.pathsep.join(entries)) if entries else None
    return Path(found) if found else None
