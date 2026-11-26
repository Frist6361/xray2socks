"""Account-free WireGuard WARP exposed as a local SOCKS5 bootstrap."""

from __future__ import annotations

import hashlib
import platform
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Tuple

from . import core, runner
from .errors import ProcessError

WGCF_WINDOWS_URL = "https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_windows_amd64.exe"
WGCF_WINDOWS_SHA256 = "e222fd9443d7cb3264d825a3e86967797fc9c938507c5d93e3cc21e4aed11dcc"
DEFAULT_BOOTSTRAP_PORT = 40001


def profile_path(home: Path) -> Path:
    return Path(home) / "wgcf" / "wgcf-profile.conf"


def _parse_profile(path: Path) -> Dict[Tuple[str, str], str]:
    values: Dict[Tuple[str, str], str] = {}
    section = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif "=" in line:
            key, value = line.split("=", 1)
            values[(section, key.strip())] = value.strip()
    return values


def build_config(profile: Path, port: int, error_log: Path) -> dict:
    """Translate wgcf-profile.conf into an Xray WireGuard outbound."""
    values = _parse_profile(profile)
    address = [part.strip() for part in values[("[Interface]", "Address")].split(",")]
    return {
        "log": {"loglevel": "warning", "error": str(error_log)},
        "inbounds": [
            {
                "tag": "warp-socks",
                "listen": "127.0.0.1",
                "port": int(port),
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
        "outbounds": [
            {
                "tag": "warp",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": values[("[Interface]", "PrivateKey")],
                    "address": address,
                    "peers": [
                        {
                            "publicKey": values[("[Peer]", "PublicKey")],
                            "allowedIPs": ["0.0.0.0/0", "::/0"],
                            "endpoint": values[("[Peer]", "Endpoint")],
                        }
                    ],
                    "mtu": int(values.get(("[Interface]", "MTU"), "1280")),
                    "reserved": [0, 0, 0],
                },
            }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "inboundTag": ["warp-socks"], "outboundTag": "warp"}],
        },
    }


def _download_wgcf(directory: Path) -> Path:
    executable = directory / "wgcf.exe"
    if executable.exists() and hashlib.sha256(executable.read_bytes()).hexdigest() == WGCF_WINDOWS_SHA256:
        return executable

    try:
        with urllib.request.urlopen(WGCF_WINDOWS_URL, timeout=90) as response:
            payload = response.read()
    except (urllib.error.URLError, OSError) as exc:
        raise ProcessError(f"не удалось скачать wgcf: {exc}") from exc
    if hashlib.sha256(payload).hexdigest() != WGCF_WINDOWS_SHA256:
        raise ProcessError("SHA-256 wgcf не совпал — регистрация не будет запущена")

    directory.mkdir(parents=True, exist_ok=True)
    executable.write_bytes(payload)
    return executable


def ensure_profile(home: Path) -> Path:
    """Create a free wgcf account/profile only when no profile exists yet."""
    profile = profile_path(home)
    if profile.exists():
        return profile
    if platform.system().casefold() != "windows":
        raise ProcessError("автоматический bootstrap сейчас создаётся на Windows; на Debian/Ubuntu используйте --warp-native")

    directory = profile.parent
    executable = _download_wgcf(directory)
    account = directory / "wgcf-account.toml"
    if not account.exists():
        result = subprocess.run([str(executable), "register", "--accept-tos"], cwd=directory, check=False)
        if result.returncode != 0 and not account.exists():
            raise ProcessError(f"wgcf register завершился с кодом {result.returncode}")

    result = subprocess.run([str(executable), "generate"], cwd=directory, check=False)
    if result.returncode != 0 or not profile.exists():
        raise ProcessError(f"wgcf generate завершился с кодом {result.returncode}")
    return profile


def start_bootstrap(home: Path, port: int = DEFAULT_BOOTSTRAP_PORT) -> runner.State:
    """Start (or reuse) the account-free WARP SOCKS5 endpoint."""
    if not 1 <= int(port) <= 65535:
        raise ProcessError(f"порт WARP bootstrap вне диапазона: {port}")
    home = Path(home)
    bootstrap = home / "warp-bootstrap"
    bootstrap.mkdir(parents=True, exist_ok=True)

    current = runner.running_state(bootstrap)
    if current and int(port) in current.ports:
        return current
    if current:
        runner.stop(bootstrap)

    profile = ensure_profile(home)
    config_path = bootstrap / "config.json"
    import json

    config_path.write_text(
        json.dumps(build_config(profile, port, bootstrap / "error.log"), indent=2),
        encoding="utf-8",
    )
    core_info = core.resolve(home)
    valid, output = runner.check_config(core_info.path, config_path)
    if not valid:
        raise ProcessError("Xray отверг WireGuard bootstrap:\n" + output)
    return runner.start(core_info.path, config_path, bootstrap, [port], version="wireguard-bootstrap")
