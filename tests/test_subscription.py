"""Tests for subscription decoding and link parsing."""

from __future__ import annotations

import base64
import json

import pytest

from xray2socks import subscription
from xray2socks.errors import NodeError, SubscriptionError

UUID = "11111111-2222-3333-4444-555555555555"
PUBLIC_KEY = "z4L4kZ1s3J0bW1uV2pRc2k5Yk5GdE1oQ2V4YW1wbGU"

VLESS_REALITY = (
    f"vless://{UUID}@203.0.113.10:443"
    "?encryption=none&flow=xtls-rprx-vision&type=tcp&security=reality"
    f"&sni=cdn.example.com&fp=firefox&pbk={PUBLIC_KEY}&sid=ab12cd34&spx=%2F"
    "#%F0%9F%87%B3%F0%9F%87%B1%20Netherlands"
)

VLESS_WS = (
    f"vless://{UUID}@edge.example.com:8443"
    "?type=ws&security=tls&sni=edge.example.com&path=%2Fws%3Fed%3D2048&host=cdn.example.com"
    "#WS%20node"
)

VMESS_PAYLOAD = {
    "v": "2",
    "ps": "VMess test",
    "add": "198.51.100.7",
    "port": "443",
    "id": UUID,
    "aid": "0",
    "scy": "auto",
    "net": "ws",
    "type": "none",
    "host": "cdn.example.com",
    "path": "/ray",
    "tls": "tls",
    "sni": "cdn.example.com",
    "fp": "chrome",
    "alpn": "h2,http/1.1",
}

VMESS_LINK = "vmess://" + base64.b64encode(json.dumps(VMESS_PAYLOAD).encode()).decode()

TROJAN_LINK = (
    "trojan://s3cret@198.51.100.9:8443"
    "?security=tls&sni=trojan.example.com&type=grpc&serviceName=grpcsvc#Trojan%20test"
)


def make_subscription(*links: str) -> str:
    body = "\n".join(links) + "\n"
    return base64.b64encode(body.encode()).decode()


# ------------------------------------------------------------------- decoding
def test_decode_passthrough():
    assert subscription.decode("vless://x@y:443") == "vless://x@y:443"


def test_decode_base64():
    encoded = make_subscription(VLESS_REALITY, VLESS_WS)
    decoded = subscription.decode(encoded)
    assert decoded.count("://") == 2


def test_decode_rejects_garbage():
    with pytest.raises(SubscriptionError):
        subscription.decode("not a subscription at all")


# ---------------------------------------------------------------------- vless
def test_parse_vless_reality():
    node = subscription.parse_link(VLESS_REALITY)

    assert node.scheme == "vless"
    assert node.address == "203.0.113.10"
    assert node.port == 443
    assert node.uuid == UUID
    assert node.flow == "xtls-rprx-vision"
    assert node.network == "tcp"
    assert node.security == "reality"
    assert node.sni == "cdn.example.com"
    assert node.fingerprint == "firefox"
    assert node.public_key == PUBLIC_KEY
    assert node.short_id == "ab12cd34"
    assert node.spider_x == "/"
    assert "Netherlands" in node.remark


def test_parse_vless_websocket():
    node = subscription.parse_link(VLESS_WS)

    assert node.network == "ws"
    assert node.security == "tls"
    assert node.path == "/ws?ed=2048"
    assert node.host == "cdn.example.com"
    assert node.sni == "edge.example.com"

    stream = node.outbound("x")["streamSettings"]
    assert stream["wsSettings"] == {"path": "/ws?ed=2048", "headers": {"Host": "cdn.example.com"}}
    assert stream["tlsSettings"]["serverName"] == "edge.example.com"


def test_parse_vless_without_host():
    with pytest.raises(NodeError):
        subscription.parse_link("vless://@:443")


def test_vless_outbound_shape():
    outbound = subscription.parse_link(VLESS_REALITY).outbound("node-1")

    assert outbound["tag"] == "node-1"
    assert outbound["protocol"] == "vless"
    assert outbound["settings"]["vnext"][0]["address"] == "203.0.113.10"
    assert outbound["settings"]["vnext"][0]["users"][0] == {
        "id": UUID,
        "encryption": "none",
        "flow": "xtls-rprx-vision",
    }
    reality = outbound["streamSettings"]["realitySettings"]
    assert reality["publicKey"] == PUBLIC_KEY
    assert reality["shortId"] == "ab12cd34"
    assert reality["serverName"] == "cdn.example.com"


# ---------------------------------------------------------------------- vmess
def test_parse_vmess():
    node = subscription.parse_link(VMESS_LINK)

    assert node.scheme == "vmess"
    assert node.address == "198.51.100.7"
    assert node.port == 443
    assert node.uuid == UUID
    assert node.remark == "VMess test"
    assert node.network == "ws"
    assert node.security == "tls"
    assert node.path == "/ray"
    assert node.alpn == ["h2", "http/1.1"]
    assert node.outbound("t")["protocol"] == "vmess"


def test_parse_vmess_broken():
    with pytest.raises(NodeError):
        subscription.parse_link("vmess://!!!not-base64!!!")


# --------------------------------------------------------------------- trojan
def test_parse_trojan():
    node = subscription.parse_link(TROJAN_LINK)

    assert node.scheme == "trojan"
    assert node.password == "s3cret"
    assert node.port == 8443
    assert node.network == "grpc"
    assert node.service_name == "grpcsvc"
    assert node.sni == "trojan.example.com"

    settings = node.outbound("t")["settings"]
    assert settings["servers"][0]["password"] == "s3cret"


# ------------------------------------------------------------------- payloads
def test_parse_links_skips_unknown_schemes():
    body = make_subscription(VLESS_REALITY, "ss://YWVzOnBhc3M@1.2.3.4:8388#SS")
    nodes, skipped = subscription.parse_links(body)

    assert len(nodes) == 1
    assert skipped and "ss://" in skipped[0][0]


def test_parse_links_deduplicates():
    body = make_subscription(VLESS_REALITY, VLESS_REALITY, VLESS_WS)
    nodes, _ = subscription.parse_links(body)

    assert len(nodes) == 2


def test_parse_links_empty_subscription():
    with pytest.raises(SubscriptionError):
        subscription.parse_links(base64.b64encode(b"# nothing here\n").decode())


# --------------------------------------------------------------- validation
@pytest.mark.parametrize("port", ["0", "-1", "65536", "not-a-port"])
def test_vless_rejects_bad_ports(port):
    with pytest.raises(NodeError):
        subscription.parse_link(f"vless://{UUID}@203.0.113.10:{port}")


def test_vless_requires_valid_uuid():
    with pytest.raises(NodeError):
        subscription.parse_link("vless://@203.0.113.10:443")
    with pytest.raises(NodeError):
        subscription.parse_link("vless://not-a-uuid@203.0.113.10:443")


@pytest.mark.parametrize("port", ["-1", "70000", "broken"])
def test_vmess_rejects_bad_ports(port):
    payload = dict(VMESS_PAYLOAD, port=port)
    encoded = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    with pytest.raises(NodeError):
        subscription.parse_link(encoded)


def test_vmess_requires_uuid():
    payload = dict(VMESS_PAYLOAD, id="")
    encoded = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    with pytest.raises(NodeError):
        subscription.parse_link(encoded)


def test_bad_link_is_skipped_without_hiding_good_nodes():
    body = make_subscription(f"vless://{UUID}@203.0.113.10:0", VLESS_REALITY)
    nodes, skipped = subscription.parse_links(body)

    assert len(nodes) == 1
    assert len(skipped) == 1


# ------------------------------------------------------------- new transports
def test_trojan_reality_xhttp_roundtrip():
    link = (
        "trojan://s3cret@198.51.100.9:443?security=reality&sni=cdn.example.com"
        f"&pbk={PUBLIC_KEY}&sid=ab12cd34&spx=%2F&type=xhttp&mode=packet-up&path=%2Fxhttp"
    )
    outbound = subscription.parse_link(link).outbound("node")
    stream = outbound["streamSettings"]

    assert stream["network"] == "xhttp"
    assert stream["xhttpSettings"]["mode"] == "packet-up"
    assert stream["xhttpSettings"]["path"] == "/xhttp"
    assert stream["realitySettings"]["publicKey"] == PUBLIC_KEY
    assert stream["realitySettings"]["shortId"] == "ab12cd34"


def test_vless_xhttp_mode_is_not_grpc_mode():
    link = f"vless://{UUID}@203.0.113.10:443?type=xhttp&mode=stream-one&security=tls"
    node = subscription.parse_link(link)

    assert node.xhttp_mode == "stream-one"
    assert node.grpc_mode == "gun"
    assert node.outbound("x")["streamSettings"]["xhttpSettings"]["mode"] == "stream-one"


def test_fetch_accepts_individual_link():
    assert subscription.fetch(VLESS_REALITY) == VLESS_REALITY


def test_json_full_xray_subscription_preserves_raw_outbounds():
    reality_outbound = {
        "tag": "original-tag",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": "203.0.113.10",
                "port": 443,
                "users": [{"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}],
            }]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": "cdn.example.com",
                "fingerprint": "firefox",
                "publicKey": PUBLIC_KEY,
                "shortId": "ab12cd34",
                "spiderX": "/",
            },
        },
    }
    hysteria_outbound = {
        "protocol": "hysteria",
        "settings": {"servers": [{"address": "203.0.113.20", "port": 443}]},
        "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "hy2.example.com"}},
    }
    payload = [
        {"remarks": "Reality node", "outbounds": [reality_outbound, {"protocol": "freedom", "settings": {}}]},
        {"remarks": "Hysteria node", "outbounds": [hysteria_outbound, {"protocol": "blackhole", "settings": {}}]},
    ]

    nodes, skipped = subscription.parse_links(json.dumps(payload))
    assert skipped == []
    assert len(nodes) == 2
    assert nodes[0].label == "Reality node"
    assert nodes[0].server == "203.0.113.10:443"
    assert nodes[0].security == "reality"
    assert nodes[1].scheme == "hysteria"

    outbound = nodes[0].outbound("node-1")
    assert outbound["tag"] == "node-1"
    assert outbound["streamSettings"]["realitySettings"]["publicKey"] == PUBLIC_KEY
    assert outbound["streamSettings"]["realitySettings"]["shortId"] == "ab12cd34"
    assert outbound["settings"]["vnext"][0]["users"][0]["flow"] == "xtls-rprx-vision"


def test_base64_json_subscription():
    payload = [{"remarks": "JSON", "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "203.0.113.30", "port": 443, "users": [{"id": UUID}]}]},
        "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "cdn.example.com"}},
    }]}]
    encoded = base64.b64encode(json.dumps(payload).encode()).decode()

    nodes, _ = subscription.parse_links(encoded)
    assert len(nodes) == 1
    assert nodes[0].address == "203.0.113.30"
    assert nodes[0].raw_outbound is not None
