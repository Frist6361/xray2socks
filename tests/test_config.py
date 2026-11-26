"""Tests for the Xray configuration builder."""

from __future__ import annotations

import json

import pytest

from xray2socks import config
from xray2socks.errors import NodeError
from xray2socks.models import Node


def make_node(port: int = 443, remark: str = "") -> Node:
    return Node(
        scheme="vless",
        address="203.0.113.10",
        port=port,
        remark=remark or f"node-{port}",
        uuid="11111111-2222-3333-4444-555555555555",
        flow="xtls-rprx-vision",
        network="tcp",
        security="reality",
        sni="cdn.example.com",
        fingerprint="firefox",
        public_key="z4L4kZ1s3J0bW1uV2pRc2k5Yk5GdE1oQ2V4YW1wbGU",
        short_id="ab12cd34",
    )


NODES = [make_node(443, "NL"), make_node(8443, "PL"), make_node(10443, "DE")]


# ------------------------------------------------------------------ endpoints
def test_default_plan_has_auto_port_first():
    rendered = config.build(NODES, config.Options())

    assert rendered.ports == [1080, 1081, 1082, 1083]
    assert [endpoint.role for endpoint in rendered.endpoints] == ["auto", "node", "node", "node"]
    assert rendered.endpoints[1].url == "socks5h://127.0.0.1:1081"


def test_single_node_uses_auto_port():
    rendered = config.build([make_node()], config.Options())

    assert rendered.ports == [1080]
    assert rendered.endpoints[0].role == "node"
    assert "balancers" not in rendered.config["routing"]


def test_no_auto_uses_port_base():
    rendered = config.build(NODES, config.Options(auto=False, port_base=7000))

    assert rendered.ports == [7000, 7001, 7002]
    assert "balancers" not in rendered.config["routing"]
    assert "observatory" not in rendered.config


def test_custom_ports():
    rendered = config.build(NODES, config.Options(auto_port=9050, port_base=9051))
    assert rendered.ports == [9050, 9051, 9052, 9053]


def test_port_collision_is_rejected():
    with pytest.raises(NodeError):
        config.build(NODES, config.Options(auto_port=1081, port_base=1081))


def test_bad_port_rejected():
    with pytest.raises(NodeError):
        config.build(NODES, config.Options(port_base=70000))


# ------------------------------------------------------------------- inbounds
def test_inbound_settings():
    rendered = config.build(NODES, config.Options())
    inbound = rendered.config["inbounds"][0]

    assert inbound["protocol"] == "socks"
    assert inbound["listen"] == "127.0.0.1"
    assert inbound["port"] == 1080
    assert inbound["settings"] == {"auth": "noauth", "udp": True}
    assert "sniffing" not in inbound


def test_auth_and_udp_off():
    options = config.Options(username="user", password="secret", udp=False, sniff=True)
    inbound = config.build(NODES, options).config["inbounds"][0]

    assert inbound["settings"]["auth"] == "password"
    assert inbound["settings"]["accounts"] == [{"user": "user", "pass": "secret"}]
    assert "udp" not in inbound["settings"]
    assert inbound["sniffing"]["enabled"] is True


def test_auth_requires_password():
    with pytest.raises(NodeError):
        config.build(NODES, config.Options(username="user"))


# ------------------------------------------------------------------ outbounds
def test_outbounds_and_rules():
    rendered = config.build(NODES, config.Options())
    outbounds = rendered.config["outbounds"]

    assert [outbound["tag"] for outbound in outbounds] == ["node-1", "node-2", "node-3"]
    assert {outbound["protocol"] for outbound in outbounds} == {"vless"}

    rules = rendered.config["routing"]["rules"]
    assert rules[0] == {"type": "field", "inboundTag": ["socks-auto"], "balancerTag": "auto"}
    assert {"type": "field", "inboundTag": ["socks-1082"], "outboundTag": "node-2"} in rules


def test_balancer_and_observatory():
    rendered = config.build(NODES, config.Options(strategy="leastLoad"))
    routing = rendered.config["routing"]

    balancer = routing["balancers"][0]
    assert balancer["tag"] == "auto"
    assert balancer["selector"] == ["node-1", "node-2", "node-3"]
    assert balancer["strategy"]["type"] == "leastLoad"

    observatory = rendered.config["observatory"]
    assert observatory["subjectSelector"] == balancer["selector"]
    assert observatory["probeUrl"].startswith("https://")


def test_random_strategy_has_no_settings():
    rendered = config.build(NODES, config.Options(strategy="random"))
    strategy = rendered.config["routing"]["balancers"][0]["strategy"]

    assert strategy == {"type": "random"}


# ----------------------------------------------------------------- serialising
def test_dumps_is_valid_json(tmp_path):
    rendered = config.build(NODES, config.Options(log_dir=tmp_path))
    payload = json.loads(rendered.dumps())

    assert payload["log"]["error"].endswith("error.log")
    assert payload["log"]["access"] == ""

    path = rendered.write(tmp_path / "config.json")
    assert json.loads(path.read_text(encoding="utf-8"))["inbounds"][0]["port"] == 1080


def test_warp_chain_uses_modern_dialer_proxy():
    rendered = config.build(NODES, config.Options(warp_host="127.0.0.1", warp_port=40000))
    outbounds = rendered.config["outbounds"]

    assert outbounds[0] == {
        "tag": "warp",
        "protocol": "socks",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 40000}]},
    }
    for outbound in outbounds[1:]:
        assert outbound["streamSettings"]["sockopt"]["dialerProxy"] == "warp"
        assert "proxySettings" not in outbound

    selector = rendered.config["routing"]["balancers"][0]["selector"]
    assert "warp" not in selector
    assert len(selector) == len(NODES)


def test_warp_native_binds_nodes_to_interface_and_mark():
    rendered = config.build(NODES, config.Options(warp_interface="warp", warp_mark=51888))
    outbounds = rendered.config["outbounds"]

    assert all(outbound["tag"] != "warp" for outbound in outbounds)
    for outbound in outbounds:
        sockopt = outbound["streamSettings"]["sockopt"]
        assert sockopt["interface"] == "warp"
        assert sockopt["mark"] == 51888
        assert "dialerProxy" not in sockopt


def test_warp_modes_are_mutually_exclusive():
    with pytest.raises(NodeError):
        config.build(NODES, config.Options(warp_host="127.0.0.1", warp_interface="warp"))


def test_warp_port_is_validated():
    with pytest.raises(NodeError):
        config.build(NODES, config.Options(warp_host="127.0.0.1", warp_port=70000))


def test_dash_removes_empty_values():
    node = Node(scheme="vless", address="203.0.113.10", port=443, uuid="u", security="none")
    stream = node.outbound("t")["streamSettings"]

    assert stream == {"network": "tcp"}
    assert node.outbound("t")["settings"]["vnext"][0]["users"][0] == {"id": "u", "encryption": "none"}
