"""Data model for a single proxy node and its Xray outbound representation."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

#: Link schemes that Xray-core understands and this tool can convert.
SUPPORTED_SCHEMES = ("vless", "vmess", "trojan")

#: Human readable transport names for the status table.
NETWORK_LABELS = {
    "tcp": "TCP",
    "ws": "WebSocket",
    "grpc": "gRPC",
    "httpupgrade": "HTTPUpgrade",
    "xhttp": "XHTTP",
    "h2": "HTTP/2",
    "kcp": "mKCP",
    "quic": "QUIC",
}


def _clean(value: Any) -> Any:
    """Drop empty values so Xray does not receive settings it never asked for."""
    if isinstance(value, dict):
        cleaned = {k: _clean(v) for k, v in value.items()}
        return {k: v for k, v in cleaned.items() if v not in (None, "", {}, [])}
    if isinstance(value, list):
        return [_clean(v) for v in value if v not in (None, "", {}, [])]
    return value


@dataclass
class Node:
    """One proxy server parsed from a subscription link."""

    scheme: str
    address: str
    port: int
    remark: str = ""

    # vless / vmess
    uuid: str = ""
    flow: str = ""
    encryption: str = "none"
    alter_id: int = 0
    cipher: str = "auto"

    # trojan
    password: str = ""

    # transport
    network: str = "tcp"
    security: str = "none"
    sni: str = ""
    fingerprint: str = "chrome"
    public_key: str = ""
    short_id: str = ""
    spider_x: str = "/"
    path: str = "/"
    host: str = ""
    service_name: str = ""
    grpc_mode: str = "gun"
    xhttp_mode: str = "auto"
    header_type: str = "none"
    alpn: List[str] = field(default_factory=list)
    allow_insecure: bool = False

    raw: str = field(default="", repr=False)
    raw_outbound: Optional[Dict[str, Any]] = field(default=None, repr=False)

    # Коллекция источников: не участвует в outbound или дедупликации.
    origin: str = ""
    origin_id: str = ""
    origins: List[str] = field(default_factory=list)
    origin_ids: List[str] = field(default_factory=list)

    # ------------------------------------------------------------------ info
    @property
    def server(self) -> str:
        """``host:port`` of the remote server."""
        return f"{self.address}:{self.port}"

    @property
    def label(self) -> str:
        """Best available human name for the node."""
        if self.remark:
            return self.remark
        return self.server

    @property
    def transport(self) -> str:
        """Readable transport description, e.g. ``TCP · Reality``."""
        network = NETWORK_LABELS.get(self.network, self.network.upper())
        security = {
            "reality": "Reality",
            "tls": "TLS",
            "xtls": "XTLS",
            "none": "",
        }.get(self.security, self.security.upper())
        return f"{network} · {security}" if security else network

    @property
    def source_names(self) -> List[str]:
        return list(self.origins) if self.origins else ([self.origin] if self.origin else [])

    @property
    def source_ids(self) -> List[str]:
        return list(self.origin_ids) if self.origin_ids else ([self.origin_id] if self.origin_id else [])

    @property
    def origin_label(self) -> str:
        names = self.source_names
        if not names:
            return ""
        return names[0] + (f" +{len(names) - 1}" if len(names) > 1 else "")

    def add_origin(self, name: str, source_id: str = "") -> None:
        """Track every source containing this node, including deduplicated ones."""
        if name:
            if not self.origin:
                self.origin = name
            if self.origin not in self.origins:
                self.origins.append(self.origin)
            if name not in self.origins:
                self.origins.append(name)
        if source_id:
            if not self.origin_id:
                self.origin_id = source_id
            if self.origin_id not in self.origin_ids:
                self.origin_ids.append(self.origin_id)
            if source_id not in self.origin_ids:
                self.origin_ids.append(source_id)

    def identity(self) -> tuple:
        """Everything that changes the actual outbound, excluding its name/source."""
        if self.raw_outbound is not None:
            normalized = copy.deepcopy(self.raw_outbound)
            normalized.pop("tag", None)
            return ("raw-outbound", json.dumps(normalized, sort_keys=True, ensure_ascii=False))
        return (
            self.scheme,
            self.address,
            self.port,
            self.uuid,
            self.password,
            self.encryption,
            self.alter_id,
            self.cipher,
            self.flow,
            self.network,
            self.security,
            self.sni,
            self.fingerprint,
            self.public_key,
            self.short_id,
            self.spider_x,
            self.path,
            self.host,
            self.service_name,
            self.grpc_mode,
            self.xhttp_mode,
            self.header_type,
            tuple(self.alpn),
            self.allow_insecure,
        )

    def same_as(self, other: "Node") -> bool:
        """Cheap dedupe key: identical endpoint, credentials and transport."""
        return self.identity() == other.identity()

    # -------------------------------------------------------------- outbound
    def outbound(self, tag: str) -> Dict[str, Any]:
        """Build a complete Xray outbound for this node."""
        if self.raw_outbound is not None:
            outbound = copy.deepcopy(self.raw_outbound)
            outbound["tag"] = tag
            return outbound
        return _clean(
            {
                "tag": tag,
                "protocol": self.scheme,
                "settings": self._protocol_settings(),
                "streamSettings": self._stream_settings(),
            }
        )

    def _protocol_settings(self) -> Dict[str, Any]:
        if self.scheme == "vless":
            user: Dict[str, Any] = {"id": self.uuid, "encryption": self.encryption or "none"}
            if self.flow:
                user["flow"] = self.flow
            return {"vnext": [{"address": self.address, "port": self.port, "users": [user]}]}

        if self.scheme == "vmess":
            user = {
                "id": self.uuid,
                "alterId": self.alter_id,
                "security": self.cipher or "auto",
            }
            return {"vnext": [{"address": self.address, "port": self.port, "users": [user]}]}

        if self.scheme == "trojan":
            server: Dict[str, Any] = {"address": self.address, "port": self.port, "password": self.password}
            if self.flow:
                server["flow"] = self.flow
            return {"servers": [server]}

        raise ValueError(f"unsupported scheme: {self.scheme}")

    def _stream_settings(self) -> Dict[str, Any]:
        stream: Dict[str, Any] = {"network": self.network}

        if self.network == "ws":
            ws: Dict[str, Any] = {"path": self.path or "/"}
            if self.host:
                ws["headers"] = {"Host": self.host}
            stream["wsSettings"] = ws
        elif self.network == "grpc":
            stream["grpcSettings"] = {
                "serviceName": self.service_name,
                "multiMode": self.grpc_mode == "multi",
            }
        elif self.network == "httpupgrade":
            upgrade: Dict[str, Any] = {"path": self.path or "/"}
            if self.host:
                upgrade["host"] = self.host
            stream["httpupgradeSettings"] = upgrade
        elif self.network == "xhttp":
            xhttp: Dict[str, Any] = {"path": self.path or "/", "mode": self.xhttp_mode or "auto"}
            if self.host:
                xhttp["host"] = self.host
            stream["xhttpSettings"] = xhttp
        elif self.network == "tcp" and self.header_type == "http":
            stream["tcpSettings"] = {"header": {"type": "http", "request": {"path": [self.path or "/"]}}}

        if self.security == "reality":
            stream["security"] = "reality"
            stream["realitySettings"] = {
                "serverName": self.sni,
                "fingerprint": self.fingerprint,
                "publicKey": self.public_key,
                "shortId": self.short_id,
                "spiderX": self.spider_x or "/",
            }
        elif self.security in ("tls", "xtls"):
            stream["security"] = "tls"
            tls: Dict[str, Any] = {
                "serverName": self.sni,
                "fingerprint": self.fingerprint,
                "allowInsecure": bool(self.allow_insecure),
            }
            if self.alpn:
                tls["alpn"] = list(self.alpn)
            stream["tlsSettings"] = tls

        return stream

    # ------------------------------------------------------------------ misc
    def summary(self) -> List[str]:
        """Short facts used by ``list`` and ``status`` output."""
        facts = [self.transport]
        if self.sni:
            facts.append(f"SNI {self.sni}")
        if self.flow:
            facts.append(self.flow)
        return facts


def sort_nodes(nodes: List[Node]) -> List[Node]:
    """Stable O(n) dedupe that preserves every source membership."""
    unique: List[Node] = []
    seen = {}
    for node in nodes:
        identity = node.identity()
        existing = seen.get(identity)
        if existing is None:
            seen[identity] = node
            unique.append(node)
            continue
        for index, name in enumerate(node.source_names):
            source_id = node.source_ids[index] if index < len(node.source_ids) else ""
            existing.add_origin(name, source_id)
    return unique
