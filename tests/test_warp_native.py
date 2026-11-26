"""Account-free warp-native interface integration (mocked at OS boundary)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from xray2socks import warp_native
from xray2socks.errors import ProcessError, SubscriptionError

UUID = "11111111-2222-3333-4444-555555555555"
LINK = f"vless://{UUID}@203.0.113.10:443#Node"


def test_native_fetch_invokes_curl_with_interface_and_ua(monkeypatch):
    monkeypatch.setattr(warp_native.platform, "system", lambda: "Linux")
    monkeypatch.setattr(warp_native.shutil, "which", lambda name: "/usr/bin/curl")
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        return SimpleNamespace(returncode=0, stdout=LINK.encode(), stderr=b"")

    monkeypatch.setattr(warp_native.subprocess, "run", fake_run)
    body = warp_native.fetch("https://example.com/sub", "koalaclash", timeout=17)

    assert body == LINK
    command = captured["command"]
    assert command[command.index("--interface") + 1] == "warp"
    assert command[command.index("--user-agent") + 1] == "koalaclash"
    assert "--compressed" in command
    assert command[-1] == "https://example.com/sub"


def test_native_fetch_error_is_subscription_error(monkeypatch):
    monkeypatch.setattr(warp_native.platform, "system", lambda: "Linux")
    monkeypatch.setattr(warp_native.shutil, "which", lambda name: "/usr/bin/curl")
    monkeypatch.setattr(
        warp_native.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=22, stdout=b"", stderr=b"404 Not Found"),
    )

    with pytest.raises(SubscriptionError, match="404 Not Found"):
        warp_native.fetch("https://example.com/sub", "happ")


def test_native_mode_rejected_on_non_linux(monkeypatch):
    monkeypatch.setattr(warp_native.platform, "system", lambda: "Windows")
    with pytest.raises(ProcessError, match="Debian/Ubuntu"):
        warp_native.egress_ip()
    with pytest.raises(ProcessError, match="Debian/Ubuntu"):
        warp_native.install()


def test_native_egress_checks_interface_and_parses_ip(monkeypatch):
    monkeypatch.setattr(warp_native.platform, "system", lambda: "Linux")
    monkeypatch.setattr(warp_native, "interface_exists", lambda interface: True)
    monkeypatch.setattr(warp_native, "fetch", lambda *args, **kwargs: "203.0.113.50\n")

    ip, latency = warp_native.egress_ip()
    assert ip == "203.0.113.50"
    assert latency >= 0


def test_missing_native_interface_has_install_hint(monkeypatch):
    monkeypatch.setattr(warp_native.platform, "system", lambda: "Linux")
    monkeypatch.setattr(warp_native, "interface_exists", lambda interface: False)

    with pytest.raises(ProcessError, match="warp --install"):
        warp_native.egress_ip()


def test_installer_checksum_is_pinned():
    assert warp_native.INSTALL_URL.endswith("/3.0/install.sh")
    assert len(warp_native.INSTALL_SHA256) == 64
    int(warp_native.INSTALL_SHA256, 16)
