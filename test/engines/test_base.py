from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from caliper.engines.base import EngineStatus, engine_home, find_tool, run_process

PY = sys.executable


def script(code: str, tmp_path: Path, **kwargs):
    kwargs.setdefault("timeout", 30)
    return run_process([PY, "-c", code], tmp_path, **kwargs)


def test_success_captures_streams_and_input(tmp_path) -> None:
    result = script(
        "import sys; print(sys.stdin.read().upper()); print('e', file=sys.stderr); sys.exit(3)",
        tmp_path,
        input_data=b"abc",
    )
    assert (result.returncode, result.stdout_text, result.stderr_text) == (3, "ABC\n", "e\n")
    assert result.failure_status is None


def test_large_input_and_output_do_not_deadlock(tmp_path) -> None:
    result = script(
        "import sys; d=sys.stdin.buffer.read(); sys.stderr.write('x'*200000); "
        "sys.stdout.buffer.write(d)",
        tmp_path,
        input_data=b"y" * 3_000_000,
    )
    assert result.returncode == 0 and len(result.stdout) == 3_000_000


def test_missing_executable_and_directory(tmp_path) -> None:
    result = run_process(["caliper-no-such-tool"], tmp_path, 5)
    assert result.missing and result.failure_status is EngineStatus.MISSING
    gone = run_process([PY, "-c", "1"], tmp_path / "nope", 5)
    assert gone.failure_status is EngineStatus.CRASHED


def test_timeout_kills_the_process_group(tmp_path) -> None:
    pidfile = tmp_path / "pid"
    started = time.monotonic()
    result = script(
        "import subprocess, sys, time;"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']);"
        f"open({str(pidfile)!r}, 'w').write(str(p.pid)); time.sleep(60)",
        tmp_path,
        timeout=2,
    )
    assert time.monotonic() - started < 15
    assert result.timed_out and result.returncode is None
    assert result.failure_status is EngineStatus.TIMEOUT
    child = int(pidfile.read_text())
    for _ in range(100):
        try:
            state = Path(f"/proc/{child}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except FileNotFoundError:
            break
        if state == "Z":
            break
        time.sleep(0.05)
    else:
        os.kill(child, 9)
        raise AssertionError("grandchild survived")


def test_grandchild_holding_pipes_does_not_block(tmp_path) -> None:
    started = time.monotonic()
    result = script(
        "import subprocess, sys; print('done', flush=True);"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])",
        tmp_path,
        timeout=40,
    )
    assert time.monotonic() - started < 20
    assert (result.returncode, result.stdout_text) == (0, "done\n")


def test_output_cap(tmp_path) -> None:
    result = script(
        "import sys\nwhile True: sys.stdout.write('x' * 65536)", tmp_path, max_output_bytes=100_000
    )
    assert result.truncated and result.returncode is None
    assert len(result.stdout) <= 100_000
    assert result.failure_status is EngineStatus.CRASHED


def test_environment_is_sanitised(tmp_path, monkeypatch) -> None:
    (tmp_path / "evil.py").write_text("raise SystemExit('imported repo code')")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    result = run_process(
        [
            PY,
            "-c",
            "import os; print(os.environ.get('PYTHONPATH'), os.environ['EXTRA'],"
            " os.environ['PYTHONSAFEPATH'])",
        ],
        tmp_path,
        30,
        env={"EXTRA": "1"},
    )
    assert result.stdout_text == "None 1 1\n"


def test_find_tool(tmp_path, monkeypatch) -> None:
    def make(directory: Path, name: str) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
        return path

    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "engine"))
    repo = tmp_path / "repo"
    in_repo = make(repo / "node_modules" / ".bin", "caliper-test-tool")
    on_path = make(tmp_path / "bin", "caliper-test-tool")
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(in_repo.parent), str(on_path.parent)]))
    assert find_tool("caliper-test-tool") == in_repo
    assert find_tool("caliper-test-tool", exclude_under=repo) == on_path
    bundled = make(engine_home() / "bin", "caliper-test-tool")
    assert find_tool("caliper-test-tool", exclude_under=repo) == bundled
    ruff = find_tool("ruff", exclude_under=repo)
    assert ruff is not None and ruff.parent == Path(PY).parent
    assert find_tool("caliper-no-such-tool") is None
