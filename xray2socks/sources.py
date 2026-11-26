"""Persistent collection of subscriptions, link files and individual proxy links.

A source is stored once in ``sources.json``; its downloaded payload lives in
``sources/<id>.txt``. This keeps every subscription independent: one dead URL
never prevents the remaining sources from starting, and a stale cache is always
better than losing all proxies.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from . import subscription
from .errors import SourceError, SubscriptionError
from .models import Node, sort_nodes

SOURCES_FILE = "sources.json"
SOURCES_DIR = "sources"
SCHEMA_VERSION = 1

KIND_URL = "url"
KIND_FILE = "file"
KIND_INLINE = "inline"
KINDS = (KIND_URL, KIND_FILE, KIND_INLINE)

_LINK_AT_START = re.compile(r"^\s*(?:vless|vmess|trojan)://", re.IGNORECASE)


@dataclass
class Source:
    """One saved subscription, local link file or inline proxy link."""

    id: str
    name: str
    kind: str
    location: str
    added_at: float = 0.0
    updated_at: float = 0.0
    node_count: int = 0

    @property
    def type_label(self) -> str:
        return {KIND_URL: "подписка", KIND_FILE: "файл", KIND_INLINE: "ссылка"}.get(self.kind, self.kind)

    @property
    def display_location(self) -> str:
        """Location safe to print: subscription tokens are never echoed."""
        if self.kind == KIND_URL:
            parts = urlsplit(self.location)
            if parts.hostname:
                return f"{parts.hostname}:{parts.port}" if parts.port else parts.hostname
            return "подписка"
        if self.kind == KIND_INLINE:
            return "прямая ссылка"
        return self.location

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict) -> "Source":
        source_id = str(payload.get("id", "")).strip()
        location = str(payload.get("location", "")).strip()
        kind = str(payload.get("kind", "")).strip()
        if not source_id or not location or kind not in KINDS:
            raise ValueError("incomplete source")
        return cls(
            id=source_id,
            name=str(payload.get("name") or source_id),
            kind=kind,
            location=location,
            added_at=float(payload.get("added_at") or 0.0),
            updated_at=float(payload.get("updated_at") or 0.0),
            node_count=max(0, int(payload.get("node_count") or 0)),
        )


@dataclass
class SourceReport:
    """How one source behaved during a collection load."""

    source: Source
    status: str = "кэш"
    nodes: int = 0
    skipped: int = 0
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.nodes > 0

    @property
    def stale(self) -> bool:
        return bool(self.error and self.nodes)


@dataclass
class Collection:
    """Merged nodes plus per-source diagnostics."""

    nodes: List[Node] = field(default_factory=list)
    reports: List[SourceReport] = field(default_factory=list)
    duplicates: int = 0
    skipped_links: int = 0

    @property
    def source_count(self) -> int:
        return len(self.reports)

    @property
    def healthy_sources(self) -> int:
        return sum(report.ok for report in self.reports)

    @property
    def description(self) -> str:
        return f"{self.healthy_sources}/{self.source_count} источников"


# --------------------------------------------------------------------- storage
def sources_path(home: Path) -> Path:
    return Path(home) / SOURCES_FILE


def cache_path(home: Path, source: Source) -> Path:
    return Path(home) / SOURCES_DIR / f"{source.id}.txt"


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def _write_cache(home: Path, source: Source, body: str) -> None:
    _atomic_write(cache_path(home, source), body)


def _read_cache(home: Path, source: Source) -> str:
    try:
        return cache_path(home, source).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def load_sources(home: Path, migrate: bool = True) -> List[Source]:
    """Read the saved collection, migrating the 0.1 single-subscription cache."""
    home = Path(home)
    path = sources_path(home)
    if not path.exists():
        return _migrate_legacy(home) if migrate else []

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        entries = payload.get("sources", [])
        if not isinstance(entries, list):
            raise ValueError("sources is not a list")
        return [Source.from_dict(item) for item in entries if isinstance(item, dict)]
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise SourceError(f"повреждён файл {path}: {exc}. Исправьте его или удалите и добавьте источники заново") from exc


def save_sources(home: Path, sources: List[Source]) -> None:
    payload = {"version": SCHEMA_VERSION, "sources": [source.to_dict() for source in sources]}
    _atomic_write(sources_path(home), json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _migrate_legacy(home: Path) -> List[Source]:
    body_path = Path(home) / "subscription.txt"
    if not body_path.exists():
        return []
    try:
        body = body_path.read_text(encoding="utf-8", errors="replace")
        nodes, _ = subscription.parse_links(body)
    except (OSError, SubscriptionError):
        return []

    url = ""
    with contextlib.suppress(OSError):
        url = (Path(home) / "subscription.url").read_text(encoding="utf-8").strip()

    kind = KIND_URL if url.startswith(("http://", "https://")) else KIND_INLINE
    location = url if kind == KIND_URL else body
    name = urlsplit(url).hostname or "Основная подписка"
    source = Source(
        id=_make_id(kind, location),
        name=name,
        kind=kind,
        location=location,
        added_at=body_path.stat().st_mtime,
        updated_at=body_path.stat().st_mtime,
        node_count=len(nodes),
    )
    _write_cache(home, source, body)
    save_sources(home, [source])
    return [source]


# ---------------------------------------------------------------------- adding
def _make_id(kind: str, location: str) -> str:
    digest = hashlib.sha256((kind + "\0" + location).encode("utf-8")).hexdigest()
    return "src-" + digest[:10]


def _classify(location: str) -> Tuple[str, str]:
    value = location.strip()
    if not value:
        raise SourceError("пустая ссылка на источник")

    if _LINK_AT_START.match(value) or ("\n" in value and _LINK_AT_START.search(value)):
        return KIND_INLINE, value

    if value.startswith(("http://", "https://")):
        parts = urlsplit(value)
        if not parts.hostname:
            raise SourceError("в ссылке подписки нет хоста")
        try:
            _ = parts.port  # Validate a malformed numeric port before saving the URL.
        except ValueError as exc:
            raise SourceError(f"некорректный порт в ссылке подписки: {exc}") from exc
        return KIND_URL, value

    if value.startswith("file://"):
        value = subscription.file_url_to_path(value)

    if "://" in value:
        scheme = value.split("://", 1)[0]
        raise SourceError(f"схема {scheme}:// не поддерживается как источник")

    path = Path(value).expanduser()
    if not path.exists():
        raise SourceError(f"файл не найден: {path}")
    if not path.is_file():
        raise SourceError(f"это не файл: {path}")
    return KIND_FILE, str(path.resolve())


def _unique_name(existing: List[Source], desired: str, source_id: str) -> str:
    name = " ".join(desired.split()).strip() or source_id
    name = name[:60]
    names = {source.name.casefold() for source in existing if source.id != source_id}
    if name.casefold() not in names:
        return name
    base = name
    suffix = 2
    while f"{base} #{suffix}".casefold() in names:
        suffix += 1
    return f"{base} #{suffix}"


def _default_name(kind: str, location: str, nodes: List[Node]) -> str:
    if kind == KIND_URL:
        return urlsplit(location).hostname or "Подписка"
    if kind == KIND_FILE:
        return Path(location).stem or "Файл ссылок"
    if nodes:
        return nodes[0].label
    return "Прямая ссылка"


def _fetch_with_options(location: str, options: Optional[subscription.FetchOptions]) -> str:
    if options is None:
        return subscription.fetch(location)
    return subscription.fetch(location, options=options)


def add_source(
    home: Path,
    location: str,
    name: str = "",
    fetch_options: Optional[subscription.FetchOptions] = None,
) -> Tuple[Source, bool]:
    """Validate and save a source. Returns ``(source, created)``.

    Adding the same URL/path/link twice is idempotent; an optional new name is
    applied to the existing entry instead of creating duplicate proxies.
    """
    home = Path(home)
    kind, normalized = _classify(location)
    source_id = _make_id(kind, normalized)
    existing = load_sources(home)

    for source in existing:
        if source.id == source_id:
            if name:
                source.name = _unique_name(existing, name, source.id)
                save_sources(home, existing)
            return source, False

    body = _fetch_with_options(normalized, fetch_options)
    nodes, _ = subscription.parse_links(body)

    source = Source(
        id=source_id,
        name=_unique_name(existing, name or _default_name(kind, normalized, nodes), source_id),
        kind=kind,
        location=normalized,
        added_at=time.time(),
        updated_at=time.time(),
        node_count=len(nodes),
    )
    _write_cache(home, source, body)
    existing.append(source)
    save_sources(home, existing)
    return source, True


# --------------------------------------------------------------------- removal
def _find_source(saved: List[Source], identifier: str) -> Source:
    value = identifier.strip()
    if value.isdigit():
        index = int(value)
        if 1 <= index <= len(saved):
            return saved[index - 1]

    folded = value.casefold()
    for source in saved:
        if source.id.casefold() == folded or source.name.casefold() == folded:
            return source
    raise SourceError(f"источник не найден: {identifier}. Посмотрите `xray2socks sources`")


def remove_source(home: Path, identifier: str) -> Source:
    saved = load_sources(home)
    if not saved:
        raise SourceError("коллекция источников пуста")
    source = _find_source(saved, identifier)
    remaining = [item for item in saved if item.id != source.id]
    save_sources(home, remaining)
    with contextlib.suppress(FileNotFoundError):
        cache_path(home, source).unlink()
    return source


def clear_sources(home: Path) -> int:
    saved = load_sources(home)
    for source in saved:
        with contextlib.suppress(FileNotFoundError):
            cache_path(home, source).unlink()
    save_sources(home, [])
    return len(saved)


# ---------------------------------------------------------------------- loading
def _fetch_and_cache(home: Path, source: Source, options: Optional[subscription.FetchOptions]) -> str:
    body = _fetch_with_options(source.location, options)
    # Validate before replacing a known-good cache with a broken server reply.
    subscription.parse_links(body)
    _write_cache(home, source, body)
    source.updated_at = time.time()
    return body


def load_collection(
    home: Path,
    refresh: bool = False,
    fetch_options: Optional[subscription.FetchOptions] = None,
) -> Collection:
    """Load every saved source and merge its unique nodes.

    ``refresh=False`` uses cached URL subscriptions (and fetches only missing
    caches). Local files are re-read every time because editing a file should be
    visible immediately. With ``refresh=True`` all remote sources are updated;
    failures fall back to their own cache and are reported, not fatal.
    """
    home = Path(home)
    saved = load_sources(home)
    if not saved:
        raise SubscriptionError(
            "источники не добавлены. Примеры:\n"
            "    xray2socks add https://sub.example.com/XXXXXX\n"
            "    xray2socks add ./links.txt\n"
            "    xray2socks add 'vless://…'"
        )

    collection = Collection()
    all_nodes: List[Node] = []

    for source in saved:
        report = SourceReport(source=source)
        collection.reports.append(report)
        cached = _read_cache(home, source)
        body = ""

        if source.kind == KIND_INLINE:
            body = cached or source.location
            report.status = "ссылка"
        else:
            should_fetch = source.kind == KIND_FILE or refresh or not cached
            if should_fetch:
                try:
                    body = _fetch_and_cache(home, source, fetch_options)
                    report.status = "файл" if source.kind == KIND_FILE else "обновлена"
                except SubscriptionError as exc:
                    report.error = str(exc)
                    if cached:
                        body = cached
                        report.status = "устаревший кэш"
                    else:
                        report.status = "ошибка"
                        continue
            else:
                body = cached
                report.status = "кэш"

        try:
            nodes, skipped = subscription.parse_links(body)
        except SubscriptionError as exc:
            report.error = str(exc)
            report.status = "ошибка разбора"
            continue

        for node in nodes:
            node.add_origin(source.name, source.id)
        all_nodes.extend(nodes)
        report.nodes = len(nodes)
        report.skipped = len(skipped)
        collection.skipped_links += len(skipped)
        source.node_count = len(nodes)

    collection.nodes = sort_nodes(all_nodes)
    collection.duplicates = len(all_nodes) - len(collection.nodes)
    save_sources(home, saved)

    if not collection.nodes:
        details = [f"{report.source.name}: {report.error or report.status}" for report in collection.reports]
        raise SubscriptionError("ни один источник не дал рабочих ссылок\n    " + "\n    ".join(details))
    return collection
