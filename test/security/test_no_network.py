"""The security engines make no outbound connection.

No version check, no metrics, no registry lookup: the semgrep-core binary is called
directly with local rule files. Three independent checks, on the pipeline as shipped:
nothing dials a proxy set in the environment, a dead proxy changes neither results nor
run time, and the traced process makes no network system call at all.
"""

from __future__ import annotations

import shlex
import shutil
import socket
import subprocess
import threading
import time

import pytest

from caliper.engines.semgrep import SemgrepEngine, _core_binary

PROXY_VARIABLES = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)
FILES = {
    "app/web.py": (
        "import os\nfrom flask import request\n\n\ndef ping():\n"
        '    os.system("ping " + request.args["host"])\n'
    ),
    "web/server.ts": 'app.get("/c", (req, res) => {\n  res.send(eval(req.query.e));\n});\n',
}


def data_of(result):
    assert result.data is not None, result.detail
    return result.data


def _use_proxy(monkeypatch: pytest.MonkeyPatch, address: str) -> None:
    for name in PROXY_VARIABLES:
        monkeypatch.setenv(name, address)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


def _findings(result):
    return [(f.rule_id, f.path, f.start_line, f.fingerprint) for f in result.findings]


def test_nothing_dials_the_proxy_or_opens_a_connection(tree, svd, monkeypatch):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    dialled: list[object] = []

    def accept() -> None:
        while True:
            try:
                connection, peer = listener.accept()
            except OSError:
                return
            dialled.append(peer)
            connection.close()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    _use_proxy(monkeypatch, f"http://127.0.0.1:{listener.getsockname()[1]}")

    def refuse(*args: object) -> None:
        raise AssertionError(f"connection attempted: {args}")

    with monkeypatch.context() as patch:
        # The Python side of the engines.
        patch.setattr(socket.socket, "connect", refuse)
        patch.setattr(socket.socket, "connect_ex", refuse)
        result = svd(tree(FILES))
    listener.close()
    thread.join(timeout=5)
    assert result.status.value == "ok", result.notes
    assert result.findings
    assert dialled == []


def test_a_dead_proxy_changes_neither_results_nor_run_time(tree, svd, monkeypatch):
    def measure() -> tuple[list, float]:
        outcomes, times = [], []
        for _ in range(3):
            started = time.monotonic()
            outcomes.append(_findings(svd(tree(FILES))))
            times.append(time.monotonic() - started)
        assert outcomes[0] == outcomes[1] == outcomes[2]
        return outcomes[0], min(times)

    for name in PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    direct, direct_time = measure()
    _use_proxy(monkeypatch, "http://127.0.0.1:9")
    proxied, proxied_time = measure()
    assert direct and proxied == direct
    # A connection attempt that waits for a timeout would cost seconds.
    assert proxied_time < direct_time + 1.0


def test_semgrep_core_makes_no_network_system_call(tree, tmp_path, monkeypatch):
    strace = shutil.which("strace")
    if strace is None:
        pytest.skip("strace is not installed")
    if subprocess.run(
        [strace, "-o", str(tmp_path / "probe"), "true"], capture_output=True
    ).returncode:
        pytest.skip("tracing is not permitted here")
    real = _core_binary(tmp_path)
    log = tmp_path / "network.log"
    wrapper = tmp_path / "engine" / "bin" / "semgrep-core"
    wrapper.parent.mkdir(parents=True)
    command = shlex.join([strace, "-f", "-qq", "-A", "-e", "trace=%network", "-o", str(log)])
    wrapper.write_text(f'#!/bin/sh\nexec {command} {shlex.quote(str(real))} "$@"\n')
    wrapper.chmod(0o755)
    monkeypatch.setenv("CALIPER_ENGINE_DIR", str(tmp_path / "engine"))

    result = SemgrepEngine().run(tree(FILES))
    assert result.status.value == "ok", result.detail
    assert data_of(result).issues
    traced = log.read_text("utf-8", "replace")
    calls = [line for line in traced.splitlines() if "AF_INET" in line or "connect(" in line]
    assert calls == []
