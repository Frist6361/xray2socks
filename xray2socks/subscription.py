"""Fetch, decode and parse Xray/V2Ray subscription payloads."""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.error
import urllib.request
import uuid as uuid_lib
from typing import Dict, List, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__
from .errors import NodeError, SubscriptionError
from .models import Node, sort_nodes

USER_AGENT = f"xray2socks/{__version__} (+https://github.com/)"
DEFAULT_TIMEOUT = 30.0

_WHITESPACE = re.compile(r"\s+")


# --------------------------------------------------------------------- fetch
def file_url_to_path(url: str) -> str:
    """Convert ``file://`` URLs correctly on POSIX, Windows and UNC shares."""
    parts = urlsplit(url)
    if parts.scheme.casefold() != "file":
        raise SubscriptionError(f"не file-URL: {url}")
    # localhost is equivalent to an empty authority. Any other netloc denotes
    # a UNC host and must be retained as //host/path.
    path = parts.path if parts.netloc in ("", "localhost") else f"//{parts.netloc}{parts.path}"
    return urllib.request.url2pathname(path)


def fetch(url: str, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Download a subscription.

    Accepts ``http(s)://`` URLs, local paths, ``file://`` URLs and individual
    ``vless://``/``vmess://``/``trojan://`` links.
    """
    if re.match(r"^(?:vless|vmess|trojan)://", url.strip(), re.IGNORECASE):
        return url.strip()

    if url.startswith("file://"):
        url = file_url_to_path(url)

    if "://" not in url:
        try:
            with open(url, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError as exc:
            raise SubscriptionError(f"не удалось прочитать {url}: {exc}") from exc

    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            charset = response.headers.get_content_charset() or "utf-8"
            return response.read().decode(charset, "replace")
    except urllib.error.HTTPError as exc:
        raise SubscriptionError(f"подписка недоступна: HTTP {exc.code} {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise SubscriptionError(f"нет связи с сервером подписки: {exc.reason}") from exc
    except OSError as exc:  # pragma: no cover - socket level failures
        raise SubscriptionError(f"ошибка сети: {exc}") from exc


# -------------------------------------------------------------------- decode
def _b64decode(payload: str) -> bytes:
    data = _WHITESPACE.sub("", payload).replace("-", "+").replace("_", "/")
    data += "=" * (-len(data) % 4)
    try:
        return base64.b64decode(data, validate=False)
    except (binascii.Error, ValueError) as exc:  # pragma: no cover - malformed input
        raise SubscriptionError("не удалось декодировать base64") from exc


def decode(text: str) -> str:
    """Return plain ``scheme://`` lines from a raw subscription body."""
    cleaned = text.replace("\ufeff", "").strip()
    if not cleaned:
        raise SubscriptionError("подписка пуста")

    if "://" in cleaned:
        return cleaned

    decoded = _b64decode(cleaned).decode("utf-8", "replace").strip()
    if "://" not in decoded:
        raise SubscriptionError("подписка не содержит ссылок (ни открытым текстом, ни в base64)")
    return decoded


def decode_bytes(raw: bytes) -> str:
    """Decode a subscription that was read as bytes (handles BOM / gzip-less input)."""
    return decode(raw.decode("utf-8", "replace"))


# --------------------------------------------------------------------- links
def _first(params: Dict[str, List[str]], key: str, default: str = "") -> str:
    values = params.get(key)
    if not values:
        return default
    value = values[0]
    return value if value else default


def _valid_port(value, scheme: str) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise NodeError(f"некорректный порт в ссылке {scheme}: {value!r}") from exc
    if not 1 <= port <= 65535:
        raise NodeError(f"порт вне диапазона 1..65535 в ссылке {scheme}: {port}")
    return port


def _valid_uuid(value: str, scheme: str) -> str:
    if not value:
        raise NodeError(f"в ссылке {scheme} нет UUID")
    try:
        return str(uuid_lib.UUID(value))
    except (ValueError, AttributeError) as exc:
        raise NodeError(f"некорректный UUID в ссылке {scheme}") from exc


def parse_link(link: str) -> Node:
    """Parse a single ``vless``/``vmess``/``trojan`` link."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vless":
            return _parse_vless(link)
        if scheme == "vmess":
            return _parse_vmess(link)
        if scheme == "trojan":
            return _parse_trojan(link)
    except (ValueError, UnicodeError) as exc:
        # urlsplit().port and IDNA conversion can fail on malformed user input.
        raise NodeError(f"некорректная ссылка {scheme}://: {exc}") from exc
    raise NodeError(f"схема {scheme}:// не поддерживается")


def _parse_vless(link: str) -> Node:
    parts = urlsplit(link)
    if not parts.hostname:
        raise NodeError("в ссылке vless нет адреса сервера")

    params = parse_qs(parts.query, keep_blank_values=True)
    host = _first(params, "host")
    network = _first(params, "type", "tcp").lower()
    security = _first(params, "security", "none").lower()
    mode = _first(params, "mode").lower()
    port = _valid_port(parts.port if parts.port is not None else 443, "vless")
    user_id = _valid_uuid(unquote(parts.username or ""), "vless")

    return Node(
        scheme="vless",
        address=parts.hostname,
        port=port,
        remark=unquote(parts.fragment),
        uuid=user_id,
        flow=_first(params, "flow"),
        encryption=_first(params, "encryption", "none"),
        network=network,
        security=security,
        sni=_first(params, "sni") or host,
        fingerprint=_first(params, "fp", "chrome"),
        public_key=_first(params, "pbk"),
        short_id=_first(params, "sid"),
        spider_x=_first(params, "spx", "/"),
        path=_first(params, "path", "/"),
        host=host,
        service_name=_first(params, "serviceName"),
        grpc_mode=mode if network == "grpc" and mode else "gun",
        xhttp_mode=mode if network == "xhttp" and mode else "auto",
        header_type=_first(params, "headerType", "none").lower(),
        alpn=[item for item in _first(params, "alpn").split(",") if item],
        allow_insecure=_first(params, "allowInsecure", "0").lower() in ("1", "true", "yes"),
        raw=link,
    )


def _parse_vmess(link: str) -> Node:
    payload = link[len("vmess://") :]
    payload = payload.split("#", 1)[0]
    try:
        data = json.loads(_b64decode(payload))
    except (SubscriptionError, json.JSONDecodeError) as exc:
        raise NodeError("не удалось разобрать ссылку vmess") from exc

    if not isinstance(data, dict):
        raise NodeError("некорректный vmess-конфиг")

    address = str(data.get("add", "")).strip()
    if not address:
        raise NodeError("в vmess-конфиге нет адреса сервера")

    port = _valid_port(data.get("port") or 443, "vmess")

    raw_tls = str(data.get("tls", "")).strip().lower()
    security = "tls" if raw_tls in ("tls", "reality", "xtls") else "none"
    if raw_tls == "reality":
        security = "reality"

    network = str(data.get("net", "tcp") or "tcp").lower()
    host = str(data.get("host", "") or "")
    path = str(data.get("path", "") or "/")

    # Some clients pack gRPC service name into "path"; honour it when present.
    service_name = str(data.get("serviceName", "") or "")
    grpc_mode = "gun"
    if network == "grpc" and "multiMode=true" in path:
        grpc_mode = "multi"
    if network == "grpc" and "serviceName=" in path and not service_name:
        service_name = path.split("serviceName=", 1)[1].split("&", 1)[0]
        path = "/"

    try:
        alter_id = int(data.get("aid") or 0)
    except (TypeError, ValueError):
        alter_id = 0

    return Node(
        scheme="vmess",
        address=address,
        port=port,
        remark=str(data.get("ps", "") or ""),
        uuid=_valid_uuid(str(data.get("id", "") or ""), "vmess"),
        alter_id=alter_id,
        cipher=str(data.get("scy", "auto") or "auto"),
        network=network,
        security=security,
        sni=str(data.get("sni", "") or host or address),
        fingerprint=str(data.get("fp", "chrome") or "chrome"),
        public_key=str(data.get("pbk", "") or ""),
        short_id=str(data.get("sid", "") or ""),
        path=path,
        host=host,
        service_name=service_name,
        grpc_mode=grpc_mode,
        header_type=str(data.get("type", "none") or "none").lower(),
        alpn=[item for item in str(data.get("alpn", "") or "").split(",") if item],
        raw=link,
    )


def _parse_trojan(link: str) -> Node:
    parts = urlsplit(link)
    if not parts.hostname:
        raise NodeError("в ссылке trojan нет адреса сервера")

    params = parse_qs(parts.query, keep_blank_values=True)
    host = _first(params, "host")
    network = _first(params, "type", "tcp").lower()
    mode = _first(params, "mode").lower()
    password = unquote(parts.username or "")
    if not password and parts.password:
        password = unquote(parts.password)
    if not password:
        raise NodeError("в ссылке trojan нет пароля")

    return Node(
        scheme="trojan",
        address=parts.hostname,
        port=_valid_port(parts.port if parts.port is not None else 443, "trojan"),
        remark=unquote(parts.fragment),
        password=password,
        flow=_first(params, "flow"),
        network=network,
        security=_first(params, "security", "tls").lower(),
        sni=_first(params, "sni") or _first(params, "peer") or host or parts.hostname,
        fingerprint=_first(params, "fp", "chrome"),
        public_key=_first(params, "pbk"),
        short_id=_first(params, "sid"),
        spider_x=_first(params, "spx", "/"),
        path=_first(params, "path", "/"),
        host=host,
        service_name=_first(params, "serviceName"),
        grpc_mode=mode if network == "grpc" and mode else "gun",
        xhttp_mode=mode if network == "xhttp" and mode else "auto",
        header_type=_first(params, "headerType", "none").lower(),
        alpn=[item for item in _first(params, "alpn").split(",") if item],
        allow_insecure=_first(params, "allowInsecure", "0").lower() in ("1", "true", "yes"),
        raw=link,
    )


# ------------------------------------------------------------------ payloads
def parse_links(text: str) -> Tuple[List[Node], List[Tuple[str, str]]]:
    """Parse a subscription body.

    Returns ``(nodes, skipped)`` where ``skipped`` holds ``(prefix, reason)``
    tuples for links that could not be used.
    """
    body = decode(text)
    nodes: List[Node] = []
    skipped: List[Tuple[str, str]] = []

    for line in body.splitlines():
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        if "://" not in candidate:
            continue
        try:
            nodes.append(parse_link(candidate))
        except NodeError as exc:
            skipped.append((candidate.split("://", 1)[0] + "://", str(exc)))

    if not nodes:
        raise SubscriptionError("в подписке не найдено ни одного поддерживаемого узла")

    return sort_nodes(nodes), skipped


def parse_links_safe(text: str) -> List[Node]:
    """Convenience wrapper that ignores unparsable links."""
    nodes, _ = parse_links(text)
    return nodes
