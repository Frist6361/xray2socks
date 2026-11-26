"""Cloudflare WARP through distillium/warp-native (account-free WireGuard).

The upstream project supports Debian/Ubuntu and creates a ``warp`` interface.
Xray binds node sockets to that interface with mark 51888, which also activates
the upstream fail-closed kill-switch. Subscription downloads use curl with the
same interface, so neither request path falls back to the ordinary connection.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Optional, Tuple

from .errors import ProcessError, SubscriptionError

INSTALL_URL = "https://raw.githubusercontent.com/distillium/warp-native/3.0/install.sh"
INSTALL_SHA256 = "afd6db07d6739d0ff5b077f2787ebc6acf1ce83dcb5ffb9023e1a01b778c56c6"
WGCF_VERSION = "v2.3.1"
WGCF_URL = "https://github.com/ViRb3/wgcf/releases/download/{version}/wgcf_{number}_linux_{arch}"
WGCF_SHA256 = {
    "amd64": "4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8",
    "arm64": "710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301",
    "armv7": "de57cf6cdc8678cb15ae1cde75dacca39959e30a3a27482a14b9828da2308f03",
}
WGCF_DIR = Path("/opt/warp-native/wgcf")
DEFAULT_INTERFACE = "warp"
DEFAULT_MARK = 51888

_IP_ENDPOINTS = (
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://ifconfig.me/ip",
)


def _require_linux() -> None:
    if platform.system().casefold() != "linux":
        raise ProcessError("--warp-native поддерживается только на Debian/Ubuntu Linux (интерфейс WireGuard warp)")


def _require_debian() -> None:
    _require_linux()
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    identifiers = set()
    for line in text.splitlines():
        if line.startswith(("ID=", "ID_LIKE=")):
            identifiers.update(re.findall(r"[a-z]+", line.casefold()))
    if not identifiers.intersection({"debian", "ubuntu"}):
        raise ProcessError("distillium/warp-native поддерживает только Debian/Ubuntu")


def interface_exists(interface: str = DEFAULT_INTERFACE) -> bool:
    return Path(f"/sys/class/net/{interface}").exists()


def fetch(
    url: str,
    user_agent: str,
    interface: str = DEFAULT_INTERFACE,
    timeout: float = 30.0,
    headers: Optional[Dict[str, str]] = None,
) -> str:
    """Fetch text through the WARP interface, never through the default route."""
    _require_linux()
    curl = shutil.which("curl")
    if not curl:
        raise SubscriptionError("для загрузки через warp-native нужен curl: sudo apt-get install curl")

    command = [
        curl,
        "-sS",
        "--fail",
        "--location",
        "--compressed",
        "--max-time",
        str(max(1, int(timeout + 0.5))),
        "--interface",
        interface,
        "--user-agent",
        user_agent,
    ]
    for key, value in (headers or {}).items():
        command.extend(["--header", f"{key}: {value}"])
    command.append(url)
    try:
        result = subprocess.run(command, capture_output=True, timeout=timeout + 5, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SubscriptionError(f"не удалось выполнить curl через интерфейс {interface}: {exc}") from exc

    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise SubscriptionError(f"запрос через WARP-интерфейс {interface} не удался: {detail or result.returncode}")
    return result.stdout.decode("utf-8", "replace")


def egress_ip(interface: str = DEFAULT_INTERFACE, timeout: float = 15.0) -> Tuple[str, int]:
    """Return ``(ip, latency_ms)`` measured through the WARP interface."""
    _require_linux()
    if not interface_exists(interface):
        raise ProcessError(
            f"интерфейс {interface} не найден. Установите WARP: sudo -E xray2socks warp --install "
            "или используйте SOCKS5-вариант --warp"
        )

    started = time.monotonic()
    errors = []
    for url in _IP_ENDPOINTS:
        try:
            text = fetch(url, "xray2socks/warp-native-check", interface=interface, timeout=timeout).strip()
            return str(ipaddress.ip_address(text)), int((time.monotonic() - started) * 1000)
        except (SubscriptionError, ValueError) as exc:
            errors.append(str(exc))
    raise ProcessError("WARP-интерфейс существует, но выход в интернет через него не работает: " + "; ".join(errors))


def geo(ip: str, interface: str = DEFAULT_INTERFACE, timeout: float = 8.0) -> Dict[str, str]:
    """Geolocate through the WARP interface (no direct host-IP request)."""
    import json

    try:
        payload = json.loads(fetch(f"https://ipwho.is/{ip}", "xray2socks/warp-native-check", interface, timeout))
    except (SubscriptionError, ValueError):
        return {}
    if not isinstance(payload, dict) or payload.get("success") is False:
        return {}
    return {
        "country": str(payload.get("country") or ""),
        "city": str(payload.get("city") or ""),
        "isp": str((payload.get("connection") or {}).get("isp") or ""),
    }


def _download_bytes(url: str, timeout: float = 60.0) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.read()
    except (urllib.error.URLError, OSError) as exc:
        raise ProcessError(f"не удалось скачать {url}: {exc}") from exc


def _wgcf_arch() -> str:
    machine = platform.machine().casefold()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("aarch64", "arm64"):
        return "arm64"
    if machine.startswith("armv7"):
        return "armv7"
    raise ProcessError(f"для архитектуры {platform.machine()} нет закреплённого wgcf {WGCF_VERSION}")


def _ensure_curl() -> None:
    """Install the downloader needed by both upstream and native fetching."""
    environment = os.environ.copy()
    environment["DEBIAN_FRONTEND"] = "noninteractive"
    commands = (
        ["apt-get", "update", "-qq"],
        ["apt-get", "install", "-y", "curl", "ca-certificates"],
    )
    for command in commands:
        try:
            result = subprocess.run(command, check=False, env=environment)
        except OSError as exc:
            raise ProcessError(f"не удалось установить curl/ca-certificates: {exc}") from exc
        if result.returncode != 0:
            raise ProcessError(f"{' '.join(command)} завершился с кодом {result.returncode}")


def _prepare_wgcf(arch: str) -> Path:
    """Preinstall a pinned, verified binary that the patched script will use."""
    name = f"wgcf_{WGCF_VERSION.lstrip('v')}_linux_{arch}"
    url = WGCF_URL.format(version=WGCF_VERSION, number=WGCF_VERSION.lstrip("v"), arch=arch)
    expected = WGCF_SHA256[arch]
    destination = WGCF_DIR / name

    if destination.exists() and hashlib.sha256(destination.read_bytes()).hexdigest() == expected:
        destination.chmod(0o755)
        return destination

    binary = _download_bytes(url, timeout=120)
    if hashlib.sha256(binary).hexdigest() != expected:
        raise ProcessError(f"SHA-256 wgcf {WGCF_VERSION} ({arch}) не совпал — файл не будет запущен")

    WGCF_DIR.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(binary)
    destination.chmod(0o755)
    return destination


def _patch_installer(script: bytes, arch: str) -> bytes:
    """Remove upstream's unverified latest-wgcf download from the pinned script."""
    text = script.decode("utf-8")
    old_version = '''WGCF_RELEASE_URL="https://api.github.com/repos/ViRb3/wgcf/releases/latest"
WGCF_VERSION=$(curl -s "$WGCF_RELEASE_URL" | grep tag_name | cut -d '"' -f 4)

if [ -z "$WGCF_VERSION" ]; then
    error_exit "$(msg "wgcf_version_failed")"
fi'''
    old_download = '''if command -v wget &>/dev/null; then
    wget -q "$WGCF_DOWNLOAD_URL" -O "$WGCF_BINARY_NAME" || error_exit "$(msg "wgcf_download_failed")"
elif command -v curl &>/dev/null; then
    curl -sL "$WGCF_DOWNLOAD_URL" -o "$WGCF_BINARY_NAME" || error_exit "$(msg "wgcf_download_failed")"
else
    error_exit "$(msg "no_downloader")"
fi'''

    if old_version not in text or old_download not in text:
        raise ProcessError("формат install.sh изменился: отказ от запуска без ручной проверки wgcf")

    text = text.replace(old_version, f'WGCF_VERSION="{WGCF_VERSION}"', 1)
    verified_download = f'''if ! echo "{WGCF_SHA256[arch]}  $WGCF_BINARY_NAME" | sha256sum -c - &>/dev/null; then
    error_exit "Pinned wgcf $WGCF_VERSION checksum missing or mismatch"
fi'''
    text = text.replace(old_download, verified_download, 1)

    if "WGCF_RELEASE_URL" in text or "sha256sum -c" not in text:
        raise ProcessError("не удалось закрепить wgcf в install.sh")
    return text.encode("utf-8")


def install() -> None:
    """Install WARP with verified script and verified wgcf, never latest."""
    _require_debian()
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise ProcessError("установка warp-native требует root: sudo -E xray2socks warp --install")

    arch = _wgcf_arch()
    script = _download_bytes(INSTALL_URL, timeout=45)
    if hashlib.sha256(script).hexdigest() != INSTALL_SHA256:
        raise ProcessError(
            "SHA-256 установщика warp-native не совпал с закреплённым значением. "
            "Файл не запущен; проверьте новый релиз вручную"
        )
    patched_script = _patch_installer(script, arch)

    _ensure_curl()
    _prepare_wgcf(arch)

    temporary: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(prefix="xray2socks-warp-native-", suffix=".sh", delete=False) as handle:
            handle.write(patched_script)
            temporary = handle.name
        result = subprocess.run(["bash", temporary], check=False)
        if result.returncode != 0:
            raise ProcessError(f"установщик warp-native завершился с кодом {result.returncode}")
    except OSError as exc:
        raise ProcessError(f"не удалось запустить установщик warp-native: {exc}") from exc
    finally:
        if temporary:
            with contextlib.suppress(OSError):
                Path(temporary).unlink()
