"""Speak SOCKS5 by hand, so the tool can verify proxies without extra binaries."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import __version__
from .errors import ProbeError

USER_AGENT = f"xray2socks/{__version__}"

#: Endpoints used to learn the exit address, tried in order. The second one is
#: deliberately IPv4-only: many servers have no working IPv6 route, and a failed
#: AAAA attempt would otherwise burn the whole probe timeout.
IP_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("api.ipify.org", "/"),
    ("ipv4.icanhazip.com", "/"),
    ("ifconfig.me", "/ip"),
)

_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")


# -------------------------------------------------------------------- SOCKS5
def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buffer = b""
    while len(buffer) < size:
        chunk = sock.recv(size - len(buffer))
        if not chunk:
            raise ProbeError("SOCKS5-сервер закрыл соединение")
        buffer += chunk
    return buffer


def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float = 10.0,
    username: Optional[str] = None,
    password: Optional[str] = None,
) -> socket.socket:
    """Open a tunnel through a SOCKS5 proxy with the domain left for remote DNS."""
    try:
        sock = socket.create_connection((proxy_host, int(proxy_port)), timeout=timeout)
    except OSError as exc:
        raise ProbeError(f"{proxy_host}:{proxy_port} недоступен: {exc}") from exc

    try:
        methods = b"\x00" if not username else b"\x00\x02"
        sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
        version, method = _recv_exact(sock, 2)
        if version != 5:
            raise ProbeError("сервер не является SOCKS5-прокси")

        if method == 0x02:
            if not username:
                raise ProbeError("прокси требует логин и пароль")
            user = username.encode("utf-8")
            secret = (password or "").encode("utf-8")
            sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(secret)]) + secret)
            _, status = _recv_exact(sock, 2)
            if status != 0:
                raise ProbeError("SOCKS5: неверный логин или пароль")
        elif method != 0x00:
            raise ProbeError("SOCKS5: нет подходящего метода аутентификации")

        if _is_ip(dest_host):
            address = ipaddress.ip_address(dest_host)
            atyp = 0x01 if address.version == 4 else 0x04
            request = b"\x05\x01\x00" + bytes([atyp]) + address.packed
        else:
            host_bytes = dest_host.encode("idna")
            request = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes
        request += struct.pack(">H", int(dest_port))
        sock.sendall(request)

        _, reply, _, address_type = _recv_exact(sock, 4)
        if reply != 0x00:
            raise ProbeError(f"SOCKS5: запрос отклонён (код {reply})")

        if address_type == 0x01:
            _recv_exact(sock, 4)
        elif address_type == 0x04:
            _recv_exact(sock, 16)
        elif address_type == 0x03:
            length = _recv_exact(sock, 1)[0]
            _recv_exact(sock, length)
        _recv_exact(sock, 2)
        return sock
    except Exception:
        sock.close()
        raise


def _is_ip(value: str) -> bool:
    return _is_ipv4(value) or _is_ipv6(value)


def _is_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def _is_ipv6(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 6
    except ValueError:
        return False


# ------------------------------------------------------------------- HTTP(S)
class _SocksHTTPConnection(http.client.HTTPConnection):
    def __init__(self, proxy, host, port=80, timeout=10, auth=(None, None)):
        super().__init__(host, port, timeout=timeout)
        self._proxy = proxy
        self._auth = auth

    def connect(self) -> None:
        self.sock = socks5_connect(
            self._proxy[0],
            self._proxy[1],
            self.host,
            self.port,
            timeout=self.timeout or 10,
            username=self._auth[0],
            password=self._auth[1],
        )


class _SocksHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, proxy, host, port=443, timeout=10, auth=(None, None), context=None):
        super().__init__(host, port, timeout=timeout, context=context)
        self._proxy = proxy
        self._auth = auth

    def connect(self) -> None:
        raw = socks5_connect(
            self._proxy[0],
            self._proxy[1],
            self.host,
            self.port,
            timeout=self.timeout or 10,
            username=self._auth[0],
            password=self._auth[1],
        )
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def http_request(
    proxy_port: int,
    host: str,
    path: str = "/",
    timeout: float = 10.0,
    proxy_host: str = "127.0.0.1",
    tls: bool = True,
    auth: Tuple[Optional[str], Optional[str]] = (None, None),
    user_agent: str = USER_AGENT,
    destination_port: Optional[int] = None,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    """Perform a GET through SOCKS5 and return status, lowercase headers, body."""
    connection = None
    remote_port = destination_port or (443 if tls else 80)
    try:
        if tls:
            context = ssl.create_default_context()
            connection = _SocksHTTPSConnection(
                (proxy_host, proxy_port), host, remote_port, timeout=timeout, auth=auth, context=context
            )
        else:
            connection = _SocksHTTPConnection((proxy_host, proxy_port), host, remote_port, timeout=timeout, auth=auth)
        host_header = host if remote_port in (80, 443) else f"{host}:{remote_port}"
        request_headers = {
            "Host": host_header,
            "User-Agent": user_agent,
            "Accept": "*/*",
            "Connection": "close",
        }
        if extra_headers:
            request_headers.update(extra_headers)
        connection.request(
            "GET",
            path or "/",
            headers=request_headers,
        )
        response = connection.getresponse()
        headers = {key.lower(): value for key, value in response.headers.items()}
        return response.status, headers, response.read()
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise ProbeError(str(exc)) from exc
    finally:
        if connection is not None:
            connection.close()


def http_get(
    proxy_port: int,
    host: str,
    path: str = "/",
    timeout: float = 10.0,
    proxy_host: str = "127.0.0.1",
    tls: bool = True,
    auth: Tuple[Optional[str], Optional[str]] = (None, None),
) -> Tuple[int, bytes]:
    """Backward-compatible GET helper returning ``(status, body)``."""
    status, _, body = http_request(
        proxy_port,
        host,
        path,
        timeout=timeout,
        proxy_host=proxy_host,
        tls=tls,
        auth=auth,
    )
    return status, body


# -------------------------------------------------------------------- probing
@dataclass
class ProbeResult:
    """Outcome of a single SOCKS5 port check."""

    port: int = 0
    ok: bool = False
    ip: str = ""
    country: str = ""
    city: str = ""
    isp: str = ""
    latency_ms: int = 0
    error: str = ""

    @property
    def location(self) -> str:
        bits = [bit for bit in (self.country, self.city) if bit]
        return " / ".join(bits) if bits else "—"


def egress_ip(
    port: int,
    timeout: float = 12.0,
    proxy_host: str = "127.0.0.1",
    auth=(None, None),
) -> Tuple[str, int]:
    """Return ``(public_ip, milliseconds)`` for traffic exiting through ``port``.

    ``timeout`` bounds the whole lookup, so a dead node cannot stall the CLI for
    three endpoints in a row.
    """
    errors: List[str] = []
    deadline = time.monotonic() + timeout
    for host, path in IP_ENDPOINTS:
        remaining = deadline - time.monotonic()
        if remaining <= 1.0:
            errors.append("истёк общий таймаут проверки")
            break
        attempt_timeout = min(remaining, 6.0)
        started = time.monotonic()
        try:
            status, body = http_get(
                port,
                host,
                path,
                timeout=attempt_timeout,
                proxy_host=proxy_host,
                auth=auth,
            )
        except ProbeError as exc:
            errors.append(f"{host}: {exc}")
            continue
        elapsed = int((time.monotonic() - started) * 1000)
        if status != 200:
            errors.append(f"{host}: HTTP {status}")
            continue
        text = body.decode("utf-8", "replace").strip()
        match = _IPV4.search(text) or _IPV6.search(text)
        if match:
            return match.group(0), elapsed
        errors.append(f"{host}: не удалось найти IP в ответе")
    raise ProbeError("; ".join(errors) or "нет ответа")



def geo(
    ip: str,
    timeout: float = 8.0,
    proxy_port: Optional[int] = None,
    proxy_host: str = "127.0.0.1",
    auth=(None, None),
) -> dict:
    """Best-effort geolocation without leaking the host IP when proxied."""
    endpoints = (
        f"https://ipwho.is/{ip}",
        f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp",
    )
    for url in endpoints:
        try:
            if proxy_port is not None:
                parts = urlsplit(url)
                path = parts.path + (f"?{parts.query}" if parts.query else "")
                status, _, body = http_request(
                    proxy_port,
                    parts.hostname or "",
                    path,
                    timeout=timeout,
                    proxy_host=proxy_host,
                    tls=parts.scheme == "https",
                    destination_port=parts.port,
                    auth=auth,
                )
                if status != 200:
                    continue
                data = json.loads(body.decode("utf-8", "replace"))
            else:
                request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    data = json.loads(response.read().decode("utf-8", "replace"))
        except (urllib.error.URLError, OSError, ValueError, ProbeError):
            continue
        if not isinstance(data, dict):
            continue
        if data.get("success") is False or data.get("status") == "fail":
            continue
        connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
        result = {
            "country": str(data.get("country") or ""),
            "city": str(data.get("city") or ""),
            "country_code": str(data.get("country_code") or data.get("countryCode") or ""),
            "isp": str(connection.get("isp") or data.get("isp") or ""),
        }
        if result["country"] or result["city"]:
            return result
    return {}


def measure(
    port: int,
    timeout: float = 12.0,
    proxy_host: str = "127.0.0.1",
    auth=(None, None),
    with_geo: bool = True,
) -> ProbeResult:
    """Check one SOCKS5 port end to end."""
    started = time.monotonic()
    try:
        ip, latency = egress_ip(port, timeout=timeout, proxy_host=proxy_host, auth=auth)
    except ProbeError as exc:
        return ProbeResult(port=port, ok=False, error=str(exc), latency_ms=int((time.monotonic() - started) * 1000))

    result = ProbeResult(port=port, ok=True, ip=ip, latency_ms=latency)
    if with_geo:
        details = geo(ip, proxy_port=port, proxy_host=proxy_host, auth=auth)
        result.country = details.get("country", "")
        result.city = details.get("city", "")
        result.isp = details.get("isp", "")
    return result


def measure_many(ports, workers: int = 8, **kwargs) -> List[ProbeResult]:
    """Probe several ports concurrently, keeping the requested order."""
    ordered = [int(port) for port in ports]
    if len(ordered) <= 1:
        return [measure(port, **kwargs) for port in ordered]

    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=min(workers, len(ordered))) as pool:
        return list(pool.map(lambda port: measure(port, **kwargs), ordered))


def wait_ports(ports, host: str = "127.0.0.1", timeout: float = 20.0) -> bool:
    """Block until every port accepts TCP connections."""
    deadline = time.monotonic() + timeout
    pending = [int(port) for port in ports]
    while pending and time.monotonic() < deadline:
        pending = [port for port in pending if not _port_open(host, port)]
        if pending:
            time.sleep(0.15)
    return not pending


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=0.3):
            return True
    except OSError:
        return False


def friendly_error(error: str) -> str:
    """Turn noisy TLS/socket traces into a short actionable diagnostic."""
    lowered = error.casefold()
    if "no authentication" in lowered or "неверный логин" in lowered:
        return "нужен логин/пароль SOCKS5"
    if "handshake" in lowered or "timed out" in lowered or "timeout" in lowered or "таймаут" in lowered:
        return "узел не отвечает (таймаут)"
    if "connection refused" in lowered or "10061" in lowered or "отклонён" in lowered:
        return "соединение отклонено"
    if "name or service not known" in lowered or "getaddrinfo" in lowered or "11001" in lowered:
        return "не удалось разрешить домен"
    if "certificate" in lowered or "ssl" in lowered:
        return "ошибка TLS/сертификата"
    # A response can contain several endpoint attempts; show the first useful one.
    return error.split("; ", 1)[0] if error else "неизвестная ошибка"
