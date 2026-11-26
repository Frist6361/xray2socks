"""Process lifecycle and listener-address tests."""

from __future__ import annotations

import os

import pytest

from xray2socks import runner
from xray2socks.errors import ProcessError


def test_state_roundtrip(tmp_path):
    state = runner.State(pid=1234, core="/tmp/xray", config="/tmp/config.json", ports=[1080, 1081])
    runner.save_state(tmp_path, state)

    loaded = runner.load_state(tmp_path)
    assert loaded == state
    assert runner.running_state(tmp_path) is None


def test_probe_host_mapping():
    assert runner.probe_host("0.0.0.0") == "127.0.0.1"
    assert runner.probe_host("") == "127.0.0.1"
    assert runner.probe_host("::") == "::1"
    assert runner.probe_host("::1") == "::1"
    assert runner.probe_host("192.0.2.10") == "192.0.2.10"


def test_current_process_identity():
    # A venv's python.exe may be a launcher for the base interpreter, so use the
    # image reported by the OS itself rather than sys.executable.
    image = runner.process_image(os.getpid())
    assert image
    assert runner.process_matches(runner.State(pid=os.getpid(), core=image, config="")) is True
    assert runner.process_matches(runner.State(pid=os.getpid(), core=image + ".other", config="")) is False


def test_start_kills_process_when_state_cannot_be_saved(tmp_path, monkeypatch):
    class FakeProcess:
        pid = 4321
        returncode = None
        killed = False
        waited = False

        def poll(self):
            return 0 if self.killed else None

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            self.waited = True
            return 0

    process = FakeProcess()
    monkeypatch.setattr(runner.subprocess, "Popen", lambda *args, **kwargs: process)

    def fail_save(*args):
        raise OSError("disk full")

    monkeypatch.setattr(runner, "save_state", fail_save)

    with pytest.raises(OSError, match="disk full"):
        runner.start(tmp_path / "xray", tmp_path / "config.json", tmp_path, [1080], wait=False)

    assert process.killed is True
    assert process.waited is True


def test_stop_keeps_state_and_raises_when_process_survives(tmp_path, monkeypatch):
    state = runner.State(pid=999, core=str(tmp_path / "xray"), config="")
    runner.save_state(tmp_path, state)

    monkeypatch.setattr(runner, "process_matches", lambda _state: True)
    monkeypatch.setattr(runner, "pid_alive", lambda _pid: True)
    monkeypatch.setattr(runner.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(runner.time, "sleep", lambda _seconds: None)

    with pytest.raises(ProcessError, match="не удалось остановить"):
        runner.stop(tmp_path, timeout=0)

    assert runner.state_path(tmp_path).exists()


def test_stop_never_kills_unidentified_process(tmp_path, monkeypatch):
    state = runner.State(pid=999, core=str(tmp_path / "xray"), config="")
    runner.save_state(tmp_path, state)
    monkeypatch.setattr(runner, "process_matches", lambda _state: False)

    def unexpected_kill(*args, **kwargs):
        raise AssertionError("kill must not be called")

    monkeypatch.setattr(runner.subprocess, "run", unexpected_kill)
    monkeypatch.setattr(runner.os, "kill", unexpected_kill)

    assert runner.stop(tmp_path) is False
    assert not runner.state_path(tmp_path).exists()
