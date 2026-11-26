"""Safe Xray installation and version-selection tests without network access."""

from __future__ import annotations

import hashlib
import io
import zipfile

import pytest

from xray2socks import core
from xray2socks.errors import CoreError


def make_archive(binary: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr(core.exe_name(), binary)
        bundle.writestr("geoip.dat", b"geo")
    return buffer.getvalue()


def test_normalize_version():
    assert core.normalize_version("26.11.9") == "v26.11.9"
    assert core.normalize_version("v26.11.9") == "v26.11.9"
    with pytest.raises(CoreError):
        core.normalize_version("  ")


def test_safe_extract_allows_regular_files(tmp_path):
    archive = tmp_path / "ok.zip"
    archive.write_bytes(make_archive(b"xray"))
    destination = tmp_path / "out"

    with zipfile.ZipFile(archive) as bundle:
        core._safe_extract(bundle, destination)

    assert (destination / core.exe_name()).read_bytes() == b"xray"


def test_safe_extract_rejects_zip_slip(tmp_path):
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../escape.txt", b"bad")

    with zipfile.ZipFile(archive) as bundle, pytest.raises(CoreError, match="небезопасный путь"):
        core._safe_extract(bundle, tmp_path / "out")

    assert not (tmp_path / "escape.txt").exists()


def test_resolve_requested_version_bypasses_cache_and_path(tmp_path, monkeypatch):
    binary_dir = tmp_path / "cached"
    binary_dir.mkdir()
    (binary_dir / core.exe_name()).write_bytes(b"old")
    monkeypatch.setattr(core, "_candidate_dirs", lambda _home: [binary_dir])
    monkeypatch.setattr(core.shutil, "which", lambda _name: "/usr/bin/xray")
    monkeypatch.delenv("XRAY2SOCKS_XRAY", raising=False)
    monkeypatch.delenv("XRAY_PATH", raising=False)

    called = {}

    def fake_install(path, version=None, progress=None, force=False):
        called["path"] = path
        called["version"] = version
        return core.CoreInfo(path=path / core.exe_name(), version=version, source="test")

    monkeypatch.setattr(core, "install", fake_install)
    result = core.resolve(tmp_path, version="26.0.0")

    assert called["version"] == "26.0.0"
    assert result.version == "26.0.0"


def test_broken_staged_binary_does_not_replace_working_core(tmp_path, monkeypatch):
    core_dir = tmp_path / "core"
    core_dir.mkdir()
    binary = core_dir / core.exe_name()
    binary.write_bytes(b"working-old-core")

    archive_bytes = make_archive(b"broken-new-core")
    digest = hashlib.sha256(archive_bytes).hexdigest()
    monkeypatch.setattr(core, "release_asset_url", lambda version=None: ("test", "https://example.com/xray.zip"))
    monkeypatch.setattr(core, "_fetch_checksum", lambda _url: digest)
    monkeypatch.setattr(core, "_download", lambda _url, destination, progress=None: destination.write_bytes(archive_bytes))

    def fake_version(path):
        if path.read_bytes() == b"working-old-core":
            return "old"
        return ""

    monkeypatch.setattr(core, "installed_version", fake_version)

    with pytest.raises(CoreError, match="прежняя версия сохранена"):
        core.install(core_dir, force=True)

    assert binary.read_bytes() == b"working-old-core"


def test_checksum_mismatch_keeps_existing_core(tmp_path, monkeypatch):
    core_dir = tmp_path / "core"
    core_dir.mkdir()
    binary = core_dir / core.exe_name()
    binary.write_bytes(b"working-old-core")

    archive_bytes = make_archive(b"new-core")
    monkeypatch.setattr(core, "release_asset_url", lambda version=None: ("test", "https://example.com/xray.zip"))
    monkeypatch.setattr(core, "_fetch_checksum", lambda _url: "0" * 64)
    monkeypatch.setattr(core, "_download", lambda _url, destination, progress=None: destination.write_bytes(archive_bytes))

    with pytest.raises(CoreError, match="контрольная сумма"):
        core.install(core_dir, force=True)

    assert binary.read_bytes() == b"working-old-core"
