"""Egress guard for evidence fetches.

Resolve once, refuse any address that is not globally routable (plus the
100.64.0.0/10 range the tailnet uses), unwrap IPv4 carried inside IPv6, then
connect to the exact address that was checked. No redirects are followed.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

MAX_BYTES = 256 * 1024
TIMEOUT_S = 8.0
CGNAT = ipaddress.ip_network("100.64.0.0/10")
NAT64 = ipaddress.ip_network("64:ff9b::/96")
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".ts.net", ".home.arpa")

Resolver = Callable[[str, int], list[str]]


class EgressRefused(Exception):
    pass



SYSTEM_CA = "/etc/ssl/cert.pem"


def tls_context() -> ssl.SSLContext:
    """Verifying TLS context. The standalone CPython the dance master runs on
    does not know where macOS keeps its CA bundle, so name the root-owned
    system file when it exists."""
    import os

    if os.path.exists(SYSTEM_CA):
        return ssl.create_default_context(cafile=SYSTEM_CA)
    return ssl.create_default_context()

def _system_resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


def _embedded_v4(addr: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr.teredo is not None:
        return addr.teredo[1]
    if addr in NAT64:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return None


def address_allowed(raw: str) -> bool:
    addr = ipaddress.ip_address(raw.split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address):
        inner = _embedded_v4(addr)
        if inner is not None:
            return address_allowed(str(inner))
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT:
        return False
    return addr.is_global and not addr.is_multicast


def check_host(host: str) -> str:
    h = host.rstrip(".").lower()
    if not h or h == "localhost" or h.endswith(BLOCKED_SUFFIXES):
        raise EgressRefused(f"host {host!r} is not allowed")
    return h


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    address: str


def fetch(url: str, *, resolver: Resolver = _system_resolve, timeout: float = TIMEOUT_S) -> Response:
    """GET an https URL through the guard."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise EgressRefused("only https is allowed")
    host = check_host(parts.hostname or "")
    port = parts.port or 443
    addresses = resolver(host, port)
    if not addresses:
        raise EgressRefused("no address")
    bad = [a for a in addresses if not address_allowed(a)]
    if bad:
        raise EgressRefused(f"{host} resolves to a non-public address")
    pinned = addresses[0]

    ctx = tls_context()

    class Pinned(http.client.HTTPSConnection):
        def connect(self) -> None:  # connect to the checked address, keep SNI and cert checks
            sock = socket.create_connection((pinned, port), timeout=timeout)
            self.sock = ctx.wrap_socket(sock, server_hostname=host)

    conn = Pinned(host, port, timeout=timeout, context=ctx)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        conn.request("GET", path, headers={"User-Agent": "dance-master/0.1", "Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read(MAX_BYTES + 1)
    finally:
        conn.close()
    if len(body) > MAX_BYTES:
        raise EgressRefused("response too large")
    if 300 <= resp.status < 400:
        raise EgressRefused("redirects are not followed")
    return Response(resp.status, body, pinned)
