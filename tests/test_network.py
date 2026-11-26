"""Subscription User-Agent profiles and WARP-first HTTP fetching."""

from __future__ import annotations

import gzip
import re

import pytest

from xray2socks import probe, subscription
from xray2socks.errors import SubscriptionError

UUID = "11111111-2222-3333-4444-555555555555"
LINK = f"vless://{UUID}@203.0.113.10:443?security=tls&sni=cdn.example.com#Node"


class FakeHeaders:
    def get_content_charset(self):
        return "utf-8"


class FakeResponse:
    def __init__(self, body: bytes):
        self.body = body
        self.headers = FakeHeaders()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.body


@pytest.mark.parametrize("profile", ["happ", "incy", "koalaclash"])
def test_direct_fetch_uses_selected_user_agent(monkeypatch, profile):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["request"] = request
        return FakeResponse(LINK.encode())

    monkeypatch.setattr(subscription.urllib.request, "urlopen", fake_urlopen)
    body = subscription.fetch(
        "https://example.com/sub",
        options=subscription.FetchOptions(user_agent=profile),
    )

    assert body == LINK
    expected = subscription.USER_AGENT_PROFILES[profile]
    assert captured["request"].get_header("User-agent") == expected


def test_default_user_agent_is_happ(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["ua"] = request.get_header("User-agent")
        return FakeResponse(LINK.encode())

    monkeypatch.setattr(subscription.urllib.request, "urlopen", fake_urlopen)
    subscription.fetch("https://example.com/sub")
    assert captured["ua"] == "Happ/1.0.0 (Android)"


def test_warp_fetch_follows_redirect_and_decompresses(monkeypatch):
    calls = []

    def fake_request(proxy_port, host, path, **kwargs):
        calls.append((proxy_port, host, path, kwargs))
        if host == "first.example":
            return 302, {"location": "https://second.example:8443/final?download=1"}, b""
        return 200, {"content-type": "text/plain; charset=utf-8", "content-encoding": "gzip"}, gzip.compress(LINK.encode())

    monkeypatch.setattr(probe, "http_request", fake_request)
    options = subscription.FetchOptions(user_agent="koalaclash", warp_host="127.0.0.1", warp_port=40000)

    body = subscription.fetch("https://first.example/sub", options=options)

    assert body == LINK
    assert len(calls) == 2
    assert calls[0][0] == 40000
    assert calls[0][3]["proxy_host"] == "127.0.0.1"
    assert calls[0][3]["user_agent"] == "koalaclash"
    assert calls[1][1] == "second.example"
    assert calls[1][2] == "/final?download=1"
    assert calls[1][3]["destination_port"] == 8443
    assert calls[1][3]["tls"] is True


def test_malformed_redirect_is_subscription_error(monkeypatch):
    monkeypatch.setattr(
        probe,
        "http_request",
        lambda *args, **kwargs: (302, {"location": "https://example.com:bad/next"}, b""),
    )
    options = subscription.FetchOptions(warp_host="127.0.0.1")

    with pytest.raises(SubscriptionError, match="редиректа"):
        subscription.fetch("https://example.com/sub", options=options)


def test_native_fetch_uses_interface_and_user_agent(monkeypatch):
    from xray2socks import warp_native

    captured = {}

    def fake_fetch(url, user_agent, interface, timeout):
        captured.update(url=url, user_agent=user_agent, interface=interface, timeout=timeout)
        return LINK

    monkeypatch.setattr(warp_native, "fetch", fake_fetch)
    options = subscription.FetchOptions(user_agent="incy", warp_interface="warp")

    assert subscription.fetch("https://example.com/sub", options=options) == LINK
    assert captured["user_agent"] == "INCY/1.0.0/Android"
    assert captured["interface"] == "warp"


def test_warp_http_error_is_wrapped(monkeypatch):
    monkeypatch.setattr(probe, "http_request", lambda *args, **kwargs: (503, {}, b""))
    options = subscription.FetchOptions(warp_host="127.0.0.1")

    with pytest.raises(SubscriptionError, match="HTTP 503"):
        subscription.fetch("https://example.com/sub", options=options)


def test_fetch_options_validation():
    with pytest.raises(SubscriptionError):
        subscription.FetchOptions(user_agent="unknown").validate()
    with pytest.raises(SubscriptionError):
        subscription.FetchOptions(warp_host="127.0.0.1", warp_port=70000).validate()


def test_generated_hwid_is_random_incy_uuid_without_platform_data():
    first = subscription.generate_hwid()
    second = subscription.generate_hwid()

    pattern = r"[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}"
    assert re.fullmatch(pattern, first)
    assert re.fullmatch(pattern, second)
    assert first != second


def test_spoofed_hwid_headers_are_passed_through_warp(monkeypatch):
    hwid = subscription.generate_hwid()
    captured = {}

    def fake_request(proxy_port, host, path, **kwargs):
        captured.update(kwargs)
        return 200, {}, LINK.encode()

    monkeypatch.setattr(probe, "http_request", fake_request)
    options = subscription.FetchOptions(user_agent="incy", warp_host="127.0.0.1", hwid=hwid)
    body = subscription.fetch("https://example.com/sub", options=options)

    assert body == LINK
    assert captured["user_agent"] == "INCY/1.0.0/Android"
    headers = captured["extra_headers"]
    assert headers["x-hwid"] == hwid
    assert headers["X-Device-ID"] == hwid
    assert headers["x-device-os"] == "Android"
    assert headers["x-device-model"] == "Pixel 7"
    assert "Windows" not in str(headers)


def test_geo_lookup_can_use_same_proxy(monkeypatch):
    captured = {}

    def fake_request(proxy_port, host, path, **kwargs):
        captured["port"] = proxy_port
        captured["proxy_host"] = kwargs["proxy_host"]
        return 200, {}, b'{"country":"Testland","city":"Node City","connection":{"isp":"Test ISP"}}'

    monkeypatch.setattr(probe, "http_request", fake_request)
    result = probe.geo("203.0.113.10", proxy_port=1080, proxy_host="::1")

    assert result["country"] == "Testland"
    assert result["city"] == "Node City"
    assert captured == {"port": 1080, "proxy_host": "::1"}
