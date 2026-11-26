"""Render an Xray-core configuration with local SOCKS5 inbounds."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .errors import NodeError
from .models import Node

DEFAULT_AUTO_PORT = 1080
DEFAULT_PORT_BASE = 1081

STRATEGIES = ("leastLoad", "random")
LOG_LEVELS = ("debug", "info", "warning", "error", "none")

OBSERVATORY_PROBE_URL = "https://www.gstatic.com/generate_204"


@dataclass
class Options:
    """Everything the renderer needs to know about the local listeners."""

    listen: str = "127.0.0.1"
    auto_port: int = DEFAULT_AUTO_PORT
    port_base: int = DEFAULT_PORT_BASE
    auto: bool = True
    udp: bool = True
    username: Optional[str] = None
    password: Optional[str] = None
    sniff: bool = False
    strategy: str = "leastLoad"
    log_level: str = "warning"
    access_log: bool = False
    log_dir: Optional[Path] = None
    warp_host: Optional[str] = None
    warp_port: int = 40000
    warp_interface: Optional[str] = None
    warp_mark: int = 51888

    @property
    def warp_enabled(self) -> bool:
        return bool(self.warp_host)

    @property
    def warp_native_enabled(self) -> bool:
        return bool(self.warp_interface)

    def validate(self, node_count: int) -> None:
        for name, port in (("auto-port", self.auto_port), ("port-base", self.port_base)):
            if not 1 <= int(port) <= 65535:
                raise NodeError(f"порт {name} вне диапазона 1..65535: {port}")
        if self.auto and node_count > 1 and int(self.auto_port) == int(self.port_base):
            raise NodeError("auto-port и port-base не могут совпадать")
        if int(self.port_base) + node_count - 1 > 65535:
            raise NodeError("диапазон портов выходит за 65535, уменьшите port-base")
        if self.strategy not in STRATEGIES:
            raise NodeError(f"неизвестная стратегия балансировки: {self.strategy}")
        if self.log_level not in LOG_LEVELS:
            raise NodeError(f"неизвестный уровень логирования: {self.log_level}")
        if self.username and not self.password:
            raise NodeError("для SOCKS5-авторизации нужны и логин, и пароль")
        if self.warp_enabled and not 1 <= int(self.warp_port) <= 65535:
            raise NodeError(f"порт WARP вне диапазона 1..65535: {self.warp_port}")
        if self.warp_enabled and self.warp_native_enabled:
            raise NodeError("WARP SOCKS5 и warp-native нельзя включать одновременно")
        if self.warp_native_enabled and not 0 <= int(self.warp_mark) <= 0xFFFFFFFF:
            raise NodeError(f"некорректная метка WARP: {self.warp_mark}")


@dataclass
class Endpoint:
    """A local SOCKS5 listener bound to either the balancer or a single node."""

    port: int
    inbound: str
    role: str  # "auto" | "node"
    node: Optional[Node] = None
    outbound: Optional[str] = None
    host: str = "127.0.0.1"

    @property
    def url(self) -> str:
        """Ready to paste SOCKS URL (``socks5h`` = DNS through the proxy)."""
        return f"socks5h://{self.host}:{self.port}"

    @property
    def title(self) -> str:
        if self.role == "auto":
            return "auto · быстрейший узел"
        return self.node.label if self.node else "node"


@dataclass
class Rendered:
    """Result of :func:`build`."""

    config: Dict[str, Any]
    endpoints: List[Endpoint] = field(default_factory=list)

    def dumps(self) -> str:
        return json.dumps(self.config, indent=2, ensure_ascii=False) + "\n"

    @property
    def ports(self) -> List[int]:
        return [endpoint.port for endpoint in self.endpoints]

    def write(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.dumps(), encoding="utf-8")
        return path


# --------------------------------------------------------------- inbound bits
def _socks_inbound(
    tag: str,
    port: int,
    options: Options,
) -> Dict[str, Any]:
    settings: Dict[str, Any] = {}
    if options.username and options.password:
        settings["auth"] = "password"
        settings["accounts"] = [{"user": options.username, "pass": options.password}]
    else:
        settings["auth"] = "noauth"
    if options.udp:
        settings["udp"] = True

    inbound: Dict[str, Any] = {
        "tag": tag,
        "listen": options.listen,
        "port": int(port),
        "protocol": "socks",
        "settings": settings,
    }
    if options.sniff:
        inbound["sniffing"] = {
            "enabled": True,
            "destOverride": ["http", "tls", "quic"],
            "routeOnly": False,
        }
    return inbound


# ------------------------------------------------------------------ endpoints
def plan_endpoints(nodes: Sequence[Node], options: Options) -> List[Endpoint]:
    """Decide which local port maps to which node."""
    if not nodes:
        raise NodeError("нет узлов для конфигурации")

    options.validate(len(nodes))
    auto_enabled = bool(options.auto) and len(nodes) > 1

    endpoints: List[Endpoint] = []
    if auto_enabled:
        endpoints.append(
            Endpoint(port=int(options.auto_port), inbound="socks-auto", role="auto", host=options.listen)
        )

    next_port = int(options.port_base)
    used_ports = {endpoint.port for endpoint in endpoints}
    for index, node in enumerate(nodes, start=1):
        if not auto_enabled and options.auto and len(nodes) == 1:
            # Один узел: держим привычный порт «авто», балансировать нечего.
            port = int(options.auto_port)
        else:
            # Пропускаем порт балансировщика и любые уже выделенные порты.
            # Это сохраняет непрерывную нумерацию и не создаёт скрытых коллизий.
            while next_port in used_ports:
                next_port += 1
            if next_port > 65535:
                raise NodeError("не хватает свободных локальных портов, уменьшите port-base")
            port = next_port
            next_port += 1
        used_ports.add(port)
        endpoints.append(
            Endpoint(
                port=port,
                inbound=f"socks-{port}",
                role="node",
                node=node,
                outbound=f"node-{index}",
                host=options.listen,
            )
        )

    ports = [endpoint.port for endpoint in endpoints]
    if len(set(ports)) != len(ports):
        raise NodeError("конфликт локальных портов: проверьте --auto-port и --port-base")
    return endpoints


# --------------------------------------------------------------------- render
def build(nodes: Sequence[Node], options: Options) -> Rendered:
    """Build the full Xray configuration for ``nodes``."""
    nodes = list(nodes)
    endpoints = plan_endpoints(nodes, options)
    auto_enabled = any(endpoint.role == "auto" for endpoint in endpoints)

    log_dir = Path(options.log_dir) if options.log_dir else Path("logs")
    inbounds: List[Dict[str, Any]] = []
    outbounds: List[Dict[str, Any]] = []
    rules: List[Dict[str, Any]] = []

    node_tags: List[str] = []
    for endpoint in endpoints:
        inbounds.append(_socks_inbound(endpoint.inbound, endpoint.port, options))
        if endpoint.role == "node" and endpoint.node is not None:
            tag = endpoint.outbound or f"node-{len(outbounds) + 1}"
            outbound = endpoint.node.outbound(tag)
            if options.warp_enabled:
                # Xray >= 26: outbound.proxySettings was removed. dialerProxy
                # opens the TCP connection through WARP, then VLESS/Reality/TLS
                # is established on top of that tunnel.
                sockopt = outbound.setdefault("streamSettings", {}).setdefault("sockopt", {})
                sockopt["dialerProxy"] = "warp"
            elif options.warp_native_enabled:
                # distillium/warp-native: direct WireGuard interface + its
                # fail-closed nftables kill-switch for packets marked 51888.
                sockopt = outbound.setdefault("streamSettings", {}).setdefault("sockopt", {})
                sockopt["interface"] = options.warp_interface
                sockopt["mark"] = int(options.warp_mark)
            outbounds.append(outbound)
            node_tags.append(tag)
            rules.append({"type": "field", "inboundTag": [endpoint.inbound], "outboundTag": tag})

    routing: Dict[str, Any] = {"domainStrategy": "AsIs", "rules": rules}
    balancers: List[Dict[str, Any]] = []

    if options.warp_enabled:
        outbounds.insert(
            0,
            {
                "tag": "warp",
                "protocol": "socks",
                "settings": {
                    "servers": [
                        {
                            "address": options.warp_host,
                            "port": int(options.warp_port),
                        }
                    ]
                },
            },
        )

    if auto_enabled:
        auto = next(endpoint for endpoint in endpoints if endpoint.role == "auto")
        strategy: Dict[str, Any] = {"type": options.strategy}
        if options.strategy == "leastLoad":
            strategy["settings"] = {"expected": min(2, len(node_tags))}
        balancers.append({"tag": "auto", "selector": node_tags, "strategy": strategy})
        rules.insert(0, {"type": "field", "inboundTag": [auto.inbound], "balancerTag": "auto"})

    config: Dict[str, Any] = {
        "log": {
            "loglevel": options.log_level,
            "access": str(log_dir / "access.log") if options.access_log else "",
            "error": str(log_dir / "error.log"),
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing,
    }

    if balancers:
        config["routing"]["balancers"] = balancers
        config["observatory"] = {
            "subjectSelector": node_tags,
            "probeUrl": OBSERVATORY_PROBE_URL,
            "probeInterval": "180s",
            "probeTimeout": "5s",
            "enableConcurrency": True,
        }

    return Rendered(config=config, endpoints=endpoints)
