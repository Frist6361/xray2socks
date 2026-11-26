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
) -> str:
    """Fetch text through the WARP interface, never through the default route."""
    _require_linux()
    curl = shutil.which("curl")
    if not curl:
        raise SubscriptionError("для загрузки через warp-native нужен curl (пакет ставится его установщиком)")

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
        url,
    ]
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


def install() -> None:
    """Run the pinned upstream installer after verifying its SHA-256."""
    _require_debian()
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise ProcessError("установка warp-native требует root: sudo -E xray2socks warp --install")

    try:
        with urllib.request.urlopen(INSTALL_URL, timeout=45) as response:
            script = response.read()
    except (urllib.error.URLError, OSError) as exc:
        raise ProcessError(f"не удалось скачать установщик warp-native: {exc}") from exc

    digest = hashlib.sha256(script).hexdigest()
    if digest != INSTALL_SHA256:
        raise ProcessError(
            "SHA-256 установщика warp-native не совпал с закреплённым значением. "
            "Файл не запущен; проверьте новый релиз вручную"
        )

    temporary: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(prefix="xray2socks-warp-native-", suffix=".sh", delete=False) as handle:
            handle.write(script)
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
