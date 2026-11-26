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


def test_patch_installer_removes_latest_and_requires_pinned_hash():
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
    patched = warp_native._patch_installer((old_version + "\n" + old_download).encode(), "amd64").decode()

    assert f'WGCF_VERSION="{warp_native.WGCF_VERSION}"' in patched
    assert "releases/latest" not in patched
    assert "sha256sum -c" in patched
    assert warp_native.WGCF_SHA256["amd64"] in patched
    assert "wget -q" not in patched


def test_patch_installer_rejects_unexpected_upstream_format():
    with pytest.raises(ProcessError, match=r"формат install\.sh"):
        warp_native._patch_installer(b"unexpected installer", "amd64")


def test_prepare_wgcf_verifies_binary(tmp_path, monkeypatch):
    import hashlib

    payload = b"pinned-wgcf-binary"
    digest = hashlib.sha256(payload).hexdigest()
    monkeypatch.setattr(warp_native, "WGCF_DIR", tmp_path)
    monkeypatch.setattr(warp_native, "WGCF_SHA256", {"amd64": digest})
    monkeypatch.setattr(warp_native, "_download_bytes", lambda url, timeout: payload)

    destination = warp_native._prepare_wgcf("amd64")
    assert destination.read_bytes() == payload
    assert destination.name == f"wgcf_{warp_native.WGCF_VERSION.lstrip('v')}_linux_amd64"


def test_prepare_wgcf_rejects_bad_hash(tmp_path, monkeypatch):
    monkeypatch.setattr(warp_native, "WGCF_DIR", tmp_path)
    monkeypatch.setattr(warp_native, "_download_bytes", lambda url, timeout: b"untrusted")

    with pytest.raises(ProcessError, match="SHA-256 wgcf"):
        warp_native._prepare_wgcf("amd64")
    assert not list(tmp_path.iterdir())


def test_ensure_curl_installs_required_packages(monkeypatch):
    commands = []

    class Result:
        returncode = 0

    def fake_run(command, **kwargs):
        commands.append(command)
        return Result()

    monkeypatch.setattr(warp_native.subprocess, "run", fake_run)
    warp_native._ensure_curl()

    assert commands[0][:3] == ["apt-get", "update", "-qq"]
    assert commands[1] == ["apt-get", "install", "-y", "curl", "ca-certificates"]


def test_installer_checksum_is_pinned():
    assert warp_native.INSTALL_URL.endswith("/3.0/install.sh")
    assert len(warp_native.INSTALL_SHA256) == 64
    int(warp_native.INSTALL_SHA256, 16)
    assert warp_native.WGCF_VERSION == "v2.3.1"
    assert set(warp_native.WGCF_SHA256) == {"amd64", "arm64", "armv7"}
    for digest in warp_native.WGCF_SHA256.values():
        assert len(digest) == 64
        int(digest, 16)
