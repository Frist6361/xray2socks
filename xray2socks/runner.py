"""Run Xray as a detached background process and keep track of it."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import subprocess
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
def _windows_kernel32():
    import ctypes

    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    # A HANDLE is 64-bit on 64-bit Windows; the default c_int restype truncates it.
    kernel32.OpenProcess.restype = ctypes.c_void_p
    return kernel32, ctypes


def _windows_alive(pid: int) -> bool:
    kernel32, ctypes = _windows_kernel32()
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


def _windows_image(pid: int) -> str:
    kernel32, ctypes = _windows_kernel32()
    handle = kernel32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return ""
    try:
        size = ctypes.c_ulong(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            return ""
        return buffer.value
    finally:
        kernel32.CloseHandle(handle)


def process_image(pid: int) -> str:
    """Best-effort executable path, used to protect against PID reuse."""
    if not pid_alive(pid):
        return ""
    if os.name == "nt":
        try:
            return _windows_image(pid)
        except Exception:  # pragma: no cover - unusual Windows sandbox
            return ""

    with contextlib.suppress(OSError):
        return str(Path(f"/proc/{pid}/exe").resolve(strict=True))
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "comm="],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    return ""


def process_matches(state: State) -> bool:
    """Check both liveness and identity before showing or killing a PID."""
    if not pid_alive(state.pid):
        return False
    if not state.core:  # state written by an old/third-party version
        return True
    image = process_image(state.pid)
    if not image:
        # Never taskkill an unidentified process: its PID may have been reused.
        return False

    expected = os.path.normcase(os.path.abspath(state.core))
    actual = os.path.normcase(os.path.abspath(image)) if os.path.isabs(image) else image
    if os.path.isabs(image):
        return actual == expected
    return os.path.basename(image).casefold() == os.path.basename(state.core).casefold()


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


def probe_host(listen: str) -> str:
    """Address the CLI should connect to for a listener's health check."""
    if listen in ("0.0.0.0", ""):
        return "127.0.0.1"
    if listen in ("::", "::1"):
        return "::1"
    return listen


def port_open(host: str, port: int, timeout: float = 0.3) -> bool:
    try:
        with socket.create_connection((probe_host(host), int(port)), timeout=timeout):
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
    if process_matches(state):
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
            encoding="utf-8",
            errors="replace",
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
    if not ports:
        raise ProcessError("не указаны порты для запуска Xray")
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

    try:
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

        # save_state is inside the protected region too: a read-only data dir
        # must not leave a healthy but unmanaged process behind.
        save_state(data_dir, state)
    except BaseException:
        # Includes Ctrl-C while waiting for the listeners.
        if process.poll() is None:
            with contextlib.suppress(OSError):
                process.kill()
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            process.wait(timeout=3)
        raise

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
    if state is None or not process_matches(state):
        # Includes dead PIDs and live but unrelated processes after PID reuse.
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

    if pid_alive(pid):
        raise ProcessError(
            f"не удалось остановить Xray PID {pid}. Проверьте права; состояние сохранено в {state_path(data_dir)}"
        )

    clear_state(data_dir)
    return True


# ---------------------------------------------------------------------- utils
def tail_log(path: Path, lines: int = 20) -> List[str]:
    try:
        data = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return data.splitlines()[-lines:]
