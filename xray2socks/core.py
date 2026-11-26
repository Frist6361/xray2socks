"""Locate, download and install the Xray-core binary."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

from . import __version__
from .errors import CoreError

GITHUB_API = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
GITHUB_DOWNLOAD = "https://github.com/XTLS/Xray-core/releases/download/{version}/{asset}"
GITHUB_LATEST = "https://github.com/XTLS/Xray-core/releases/latest/download/{asset}"

USER_AGENT = f"xray2socks/{__version__}"

Progress = Optional[Callable[[int, int], None]]

#: Files shipped alongside the binary that geo-aware routing may need.
EXTRA_FILES = ("geoip.dat", "geosite.dat", "LICENSE")


@dataclass
class CoreInfo:
    """A usable Xray binary."""

    path: Path
    version: str = ""
    source: str = ""

    @property
    def display(self) -> str:
        return f"Xray {self.version}" if self.version else str(self.path)


def exe_name() -> str:
    return "xray.exe" if os.name == "nt" else "xray"


def target_asset() -> str:
    """Pick the release asset that matches this machine."""
    system = platform.system().lower()
    machine = platform.machine().lower()

    if machine in ("x86_64", "amd64"):
        arch = "64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64-v8a"
    elif machine in ("i386", "i686", "x86"):
        arch = "32"
    elif machine.startswith("armv7") or machine.startswith("armv6"):
        arch = "arm32-v7a"
    else:  # pragma: no cover - exotic hardware
        raise CoreError(f"неизвестная архитектура: {platform.machine()}")

    if system == "windows":
        if arch == "arm32-v7a":
            raise CoreError("Xray не поставляет сборку для 32-битного Windows ARM")
        return f"Xray-windows-{arch}.zip"

    if system == "darwin":
        if arch in ("32", "arm32-v7a"):
            raise CoreError("Xray не поставляет 32-битные сборки для macOS")
        return f"Xray-macos-{arch}.zip"

    if system == "linux":
        return f"Xray-linux-{arch}.zip"

    raise CoreError(f"неизвестная ОС: {platform.system()}")


# ------------------------------------------------------------------ versioning
def normalize_version(version: str) -> str:
    version = version.strip()
    if not version:
        raise CoreError("пустая версия Xray")
    return version if version.startswith("v") else f"v{version}"


def installed_version(binary: Path) -> str:
    """Ask the binary for its version (``Xray 26.11.9`` -> ``26.11.9``)."""
    try:
        result = subprocess.run(
            [str(binary), "version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    first_line = (result.stdout or "").splitlines()
    if not first_line:
        return ""
    words = first_line[0].split()
    return words[1] if len(words) > 1 else ""


def _request_json(url: str, timeout: float = 20.0) -> Dict[str, object]:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, OSError, ValueError) as exc:
        raise CoreError(f"GitHub API недоступен: {exc}") from exc


def release_asset_url(version: Optional[str] = None) -> Tuple[str, str]:
    """Return ``(version, download_url)`` for the release asset of this machine."""
    asset = target_asset()

    if version:
        tag = normalize_version(version)
        return tag, GITHUB_DOWNLOAD.format(version=tag, asset=asset)

    # Preferred: the API tells us the exact tag (nice for logs and caching).
    try:
        data = _request_json(GITHUB_API)
    except CoreError:
        return "latest", GITHUB_LATEST.format(asset=asset)

    tag = str(data.get("tag_name") or "latest")
    for item in data.get("assets", []) or []:  # type: ignore[union-attr]
        if isinstance(item, dict) and item.get("name") == asset:
            url = item.get("browser_download_url")
            if isinstance(url, str) and url:
                return tag, url
    return tag, GITHUB_DOWNLOAD.format(version=tag, asset=asset)


# ------------------------------------------------------------------- download
def _download(url: str, destination: Path, progress: Progress = None, timeout: float = 60.0) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            total = int(response.headers.get("Content-Length") or 0)
            done = 0
            with open(destination, "wb") as handle:
                while True:
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    handle.write(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total)
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        raise CoreError(f"не удалось скачать {url}: {exc}") from exc


def _fetch_checksum(url: str, timeout: float = 20.0) -> str:
    """Fetch the official SHA2-256 digest; installation fails closed without it."""
    request = urllib.request.Request(url + ".dgst", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            text = response.read().decode("utf-8", "replace")
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        raise CoreError(f"не удалось получить SHA-256 для проверки Xray: {exc}") from exc

    for line in text.splitlines():
        if line.upper().startswith("SHA2-256"):
            digest = line.split("=", 1)[-1].strip().lower()
            if len(digest) == 64 and all(char in "0123456789abcdef" for char in digest):
                return digest
    raise CoreError("официальный файл контрольных сумм Xray имеет неизвестный формат")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(256 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _make_executable(path: Path) -> None:
    if os.name == "nt":
        return
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _safe_extract(bundle: zipfile.ZipFile, destination: Path) -> None:
    """Extract regular files without allowing zip-slip or symlink entries."""
    members = bundle.infolist()
    if len(members) > 100:
        raise CoreError("архив Xray содержит подозрительно много файлов")
    if sum(item.file_size for item in members) > 512 * 1024 * 1024:
        raise CoreError("архив Xray слишком большой после распаковки")

    for item in members:
        normalized = item.filename.replace("\\", "/")
        relative = Path(normalized)
        if not normalized or normalized.startswith("/") or ".." in relative.parts or relative.drive:
            raise CoreError(f"небезопасный путь в архиве Xray: {item.filename}")
        mode = (item.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            raise CoreError("архив Xray содержит символические ссылки")

        target = destination / relative
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with bundle.open(item) as source, open(target, "wb") as output:
            shutil.copyfileobj(source, output)


def install(
    core_dir: Path,
    version: Optional[str] = None,
    progress: Progress = None,
    force: bool = False,
) -> CoreInfo:
    """Download and unpack Xray into ``core_dir``."""
    core_dir.mkdir(parents=True, exist_ok=True)
    binary = core_dir / exe_name()

    if binary.exists() and not force:
        current = installed_version(binary)
        if current and (not version or current == normalize_version(version).lstrip("v")):
            return CoreInfo(path=binary, version=current, source="cache")

    tag, url = release_asset_url(version)
    expected = _fetch_checksum(url)

    with tempfile.TemporaryDirectory(prefix="xray2socks-") as tmp:
        archive = Path(tmp) / "xray.zip"
        _download(url, archive, progress=progress)

        if _sha256(archive) != expected:
            raise CoreError("контрольная сумма архива Xray не совпала — скачивание повреждено")

        try:
            with zipfile.ZipFile(archive) as bundle:
                _safe_extract(bundle, Path(tmp))
        except zipfile.BadZipFile as exc:
            raise CoreError("скачанный файл не является zip-архивом Xray") from exc

        source = Path(tmp) / exe_name()
        if not source.exists():
            found = next((p for p in Path(tmp).rglob(exe_name()) if p.is_file()), None)
            if found is None:
                raise CoreError("в архиве Xray не найден исполняемый файл")
            source = found

        # Validate the staged executable first. A broken update must never
        # overwrite the last working Xray binary.
        _make_executable(source)
        detected = installed_version(source)
        if not detected:
            raise CoreError("скачанный Xray не запускается; прежняя версия сохранена")

        staged = core_dir / (exe_name() + ".new")
        try:
            shutil.copy2(source, staged)
            _make_executable(staged)
            os.replace(staged, binary)
        except OSError as exc:
            with contextlib.suppress(OSError):
                staged.unlink()
            raise CoreError(f"не удалось заменить {binary}: {exc}. Остановите прокси: xray2socks down") from exc

        for name in EXTRA_FILES:
            candidate = Path(tmp) / name
            if candidate.exists():
                shutil.copy2(candidate, core_dir / name)

    return CoreInfo(path=binary, version=detected, source=tag)


# -------------------------------------------------------------------- resolve
def _candidate_dirs(data_dir: Path) -> list:
    """Where to look for an existing binary, in priority order."""
    repo_bin = Path(__file__).resolve().parent.parent / "bin"
    return [data_dir / "core", repo_bin]


def resolve(
    data_dir: Path,
    explicit: Optional[str] = None,
    version: Optional[str] = None,
    auto_install: bool = True,
    progress: Progress = None,
) -> CoreInfo:
    """Find a usable Xray binary, optionally downloading one."""
    if explicit:
        path = Path(explicit).expanduser()
        if path.is_dir():
            path = path / exe_name()
        if not path.exists():
            raise CoreError(f"Xray не найден: {path}")
        detected = installed_version(path)
        if not detected:
            raise CoreError(f"указанный Xray не запускается: {path}")
        return CoreInfo(path=path, version=detected, source="--xray")

    env_path = os.environ.get("XRAY2SOCKS_XRAY") or os.environ.get("XRAY_PATH")
    if env_path:
        path = Path(env_path).expanduser()
        if path.is_dir():
            path = path / exe_name()
        if path.exists():
            detected = installed_version(path)
            if not detected:
                raise CoreError(f"Xray из переменной окружения не запускается: {path}")
            return CoreInfo(path=path, version=detected, source="env")

    if version:
        if not auto_install:
            raise CoreError("загрузка указанной версии Xray отключена")
        return install(data_dir / "core", version=version, progress=progress)

    for directory in _candidate_dirs(data_dir):
        candidate = directory / exe_name()
        if candidate.exists():
            detected = installed_version(candidate)
            if detected:
                return CoreInfo(path=candidate, version=detected, source="local")

    on_path = shutil.which("xray")
    if on_path:
        path = Path(on_path)
        detected = installed_version(path)
        if detected:
            return CoreInfo(path=path, version=detected, source="PATH")

    if not auto_install:
        raise CoreError("Xray не найден. Запустите `xray2socks install-core` или укажите --xray")

    return install(data_dir / "core", version=version, progress=progress)
