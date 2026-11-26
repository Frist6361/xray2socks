"""Run Xray as a detached background process and keep track of it."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .errors import ProcessError

STATE_FILE = "state.json"

# Windows process creation flags.
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200

STILL_ACTIVE = 259


@dataclass
class State:
    """Persisted information about the running Xray instance."""

    pid: int
    core: str
    config: str
    ports: List[int] = field(default_factory=list)
    version: str = ""
    started_at: float = 0.0
    listen: str = "127.0.0.1"

    @property
    def uptime(self) -> float:
        return max(0.0, time.time() - self.started_at) if self.started_at else 0.0


# ------------------------------------------------------------------- pid utils
def _windows_alive(pid: int) -> bool:
    import ctypes

    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    handle = kernel32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        code = ctypes.c_ulong(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    if os.name == "nt":
        try:
            return _windows_alive(pid)
        except Exception:  # pragma: no cover - ctypes unavailable
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:  # pragma: no cover
        return False
    return True


def port_open(host: str, port: int, timeout: float = 0.3) -> bool:
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    try:
        with socket.create_connection((probe_host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


# ----------------------------------------------------------------------- state
def state_path(data_dir: Path) -> Path:
    return Path(data_dir) / STATE_FILE


def load_state(data_dir: Path) -> Optional[State]:
    path = state_path(data_dir)
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    try:
        return State(
            pid=int(payload["pid"]),
            core=str(payload.get("core", "")),
            config=str(payload.get("config", "")),
            ports=[int(port) for port in payload.get("ports", [])],
            version=str(payload.get("version", "")),
            started_at=float(payload.get("started_at", 0.0)),
            listen=str(payload.get("listen", "127.0.0.1")),
        )
    except (KeyError, TypeError, ValueError):
        return None


def save_state(data_dir: Path, state: State) -> None:
    path = state_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(state), indent=2), encoding="utf-8")


def clear_state(data_dir: Path) -> None:
    with contextlib.suppress(FileNotFoundError):
        state_path(data_dir).unlink()


def running_state(data_dir: Path) -> Optional[State]:
    """Return the state only if the recorded process is actually alive."""
    state = load_state(data_dir)
    if state is None:
        return None
    if pid_alive(state.pid):
        return state
    return None


# ------------------------------------------------------------------- validate
def check_config(core: Path, config: Path) -> tuple:
    """Run ``xray run -test`` and return ``(ok, output)``."""
    try:
        result = subprocess.run(
            [str(core), "run", "-test", "-c", str(config)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    output = ((result.stdout or "") + (result.stderr or "")).strip()
    return result.returncode == 0, output


# ---------------------------------------------------------------------- start
def start(
    core: Path,
    config: Path,
    data_dir: Path,
    ports: Sequence[int],
    listen: str = "127.0.0.1",
    version: str = "",
    wait: bool = True,
    timeout: float = 20.0,
) -> State:
    """Spawn Xray detached and wait until its SOCKS5 ports accept connections."""
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    command = [str(core), "run", "-c", str(config)]
    kwargs: Dict[str, object] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "cwd": str(data_dir),
    }
    if os.name == "nt":
        kwargs["creationflags"] = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True

    try:
        process = subprocess.Popen(command, **kwargs)  # type: ignore[arg-type]
    except OSError as exc:
        raise ProcessError(f"не удалось запустить {core}: {exc}") from exc

    state = State(
        pid=process.pid,
        core=str(core),
        config=str(config),
        ports=sorted(int(port) for port in ports),
        version=version,
        started_at=time.time(),
        listen=listen,
    )

    if wait:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise ProcessError(_startup_error(data_dir, process.returncode))
            if all(port_open(listen, port) for port in state.ports):
                break
            time.sleep(0.15)
        else:
            raise ProcessError(_startup_error(data_dir, None, timeout))

    save_state(data_dir, state)
    return state


def _startup_error(data_dir: Path, returncode: Optional[int], timeout: float = 0.0) -> str:
    tail = tail_log(data_dir / "logs" / "error.log", 15)
    reason = f"Xray завершился с кодом {returncode}" if returncode is not None else f"порты не открылись за {timeout:.0f} с"
    message = f"{reason}."
    if tail:
        message += "\n\n" + "\n".join(tail)
    return message


# ----------------------------------------------------------------------- stop
def stop(data_dir: Path, timeout: float = 6.0) -> bool:
    """Stop the recorded instance. Returns ``True`` when something was running."""
    data_dir = Path(data_dir)
    state = load_state(data_dir)
    if state is None or not pid_alive(state.pid):
        clear_state(data_dir)
        return False

    pid = state.pid
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            text=True,
            check=False,
        )
    else:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGTERM)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            break
        time.sleep(0.1)
    else:  # still alive: be rude
        if os.name != "nt":
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGKILL)
        time.sleep(0.2)

    clear_state(data_dir)
    return True


# ---------------------------------------------------------------------- utils
def tail_log(path: Path, lines: int = 20) -> List[str]:
    try:
        data = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return data.splitlines()[-lines:]


def platform_hint() -> str:  # pragma: no cover - cosmetic
    return {"win32": "Windows", "darwin": "macOS"}.get(sys.platform, "Linux")
