"""Data model for a single proxy node and its Xray outbound representation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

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
    def fingerprint_of(self) -> str:
        return f"{self.scheme}://{self.server}"

    def same_as(self, other: "Node") -> bool:
        """Cheap dedupe key: identical endpoint + credentials + transport."""
        return (
            self.scheme,
            self.address,
            self.port,
            self.uuid or self.password,
            self.network,
            self.security,
            self.flow,
            self.sni,
            self.path,
            self.service_name,
        ) == (
            other.scheme,
            other.address,
            other.port,
            other.uuid or other.password,
            other.network,
            other.security,
            other.flow,
            other.sni,
            other.path,
            other.service_name,
        )

    # -------------------------------------------------------------- outbound
    def outbound(self, tag: str) -> Dict[str, Any]:
        """Build a complete Xray outbound for this node."""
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
    """Stable order: keep subscription order, but pull duplicates out."""
    unique: List[Node] = []
    for node in nodes:
        if not any(node.same_as(seen) for seen in unique):
            unique.append(node)
    return unique
