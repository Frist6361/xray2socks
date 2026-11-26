"""Byte-level SOCKS5 tests and diagnostics formatting."""

from __future__ import annotations

import ipaddress

from xray2socks import probe


class FakeSocket:
    def __init__(self, replies: bytes):
        self.replies = bytearray(replies)
        self.sent = bytearray()
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def recv(self, size: int) -> bytes:
        chunk = bytes(self.replies[:size])
        del self.replies[:size]
        return chunk

    def close(self) -> None:
        self.closed = True


def connect_request(monkeypatch, destination: str) -> bytes:
    fake = FakeSocket(b"\x05\x00" + b"\x05\x00\x00\x01\x7f\x00\x00\x01\x10\x80")
    monkeypatch.setattr(probe.socket, "create_connection", lambda *args, **kwargs: fake)

    sock = probe.socks5_connect("127.0.0.1", 1080, destination, 443)
    assert sock is fake
    # Skip the three-byte greeting; the rest is one CONNECT request.
    return bytes(fake.sent[3:])


def test_socks5_ipv4_uses_packed_address(monkeypatch):
    request = connect_request(monkeypatch, "192.0.2.1")
    assert request == b"\x05\x01\x00\x01" + ipaddress.ip_address("192.0.2.1").packed + b"\x01\xbb"


def test_socks5_ipv6_uses_packed_address(monkeypatch):
    request = connect_request(monkeypatch, "2001:db8::1")
    assert request == b"\x05\x01\x00\x04" + ipaddress.ip_address("2001:db8::1").packed + b"\x01\xbb"


def test_socks5_domain_uses_remote_dns(monkeypatch):
    request = connect_request(monkeypatch, "example.com")
    assert request == b"\x05\x01\x00\x03\x0bexample.com\x01\xbb"


def test_friendly_errors():
    assert probe.friendly_error("_ssl.c: The handshake operation timed out") == "узел не отвечает (таймаут)"
    assert probe.friendly_error("WinError 10061 connection refused") == "соединение отклонено"
    assert probe.friendly_error("SOCKS5: неверный логин или пароль") == "нужен логин/пароль SOCKS5"
