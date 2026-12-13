"""TLS inspection and port scanning against real local sockets (no internet)."""

from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.collectors import ports, tls
from app.lab import make_self_signed


def der_cert(*, cn="example.com", sans=("example.com",), days=(-1, 30), issuer_cn=None) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or cn)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
               .serial_number(42).not_valid_before(now + dt.timedelta(days=days[0]))
               .not_valid_after(now + dt.timedelta(days=days[1])))
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize("host,patterns,ok", [
    ("example.com", ["example.com"], True),
    ("EXAMPLE.com.", ["example.com"], True),
    ("www.example.com", ["*.example.com"], True),
    ("example.com", ["*.example.com"], False),          # wildcard does not cover the apex
    ("a.b.example.com", ["*.example.com"], False),       # only one label
    ("www.example.com.evil", ["*.example.com"], False),
    ("www.example.com", [], False),
])
def test_hostname_matches(host: str, patterns: list[str], ok: bool) -> None:
    assert tls.hostname_matches(host, patterns) is ok


def test_parse_certificate_fields() -> None:
    info = tls.parse_certificate(der_cert(sans=("example.com", "*.example.com"), issuer_cn="Test CA"), "www.example.com")
    assert info["hostname_match"] is True and info["self_signed"] is False
    assert info["issuer_cn"] == "Test CA" and info["key_type"] == "EC" and info["key_size"] == 256
    assert 28 <= info["days_remaining"] <= 30 and not info["expired"]
    assert len(info["sha256"]) == 64


def test_parse_expired_and_not_yet_valid() -> None:
    assert tls.parse_certificate(der_cert(days=(-30, -1)), "example.com")["expired"] is True
    assert tls.parse_certificate(der_cert(days=(5, 30)), "example.com")["not_yet_valid"] is True


def test_cn_used_when_no_san() -> None:
    assert tls.parse_certificate(der_cert(sans=()), "example.com")["hostname_match"] is True
    assert tls.parse_certificate(der_cert(sans=()), "other.com")["hostname_match"] is False


@pytest.fixture()
def tls_server():
    cert, key = make_self_signed("localhost", days_valid=3)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    stop = threading.Event()

    def serve():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except (TimeoutError, OSError):
                continue
            try:
                with context.wrap_socket(conn, server_side=True) as tls_conn:
                    tls_conn.recv(1)
            except (ssl.SSLError, OSError):
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield sock.getsockname()[1]
    stop.set()
    thread.join(2)
    sock.close()


async def test_scan_tls_against_local_self_signed_server(tls_server: int) -> None:
    info = await tls.scan_tls("localhost", tls_server, timeout=3, connect_host="127.0.0.1")
    assert info["reachable"] is True
    assert info["protocol"] in {"TLSv1.2", "TLSv1.3"}
    cert = info["certificate"]
    assert cert["self_signed"] and cert["hostname_match"] and cert["days_remaining"] <= 3
    assert info["trusted"] is False and info["trust_error"]
    assert info["legacy_tls"] in {False, None}  # modern server refuses TLS 1.0/1.1


async def test_scan_tls_unreachable_port() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    info = await tls.scan_tls("localhost", port, timeout=1, connect_host="127.0.0.1")
    assert info["reachable"] is False and info["error"]


async def test_scan_tls_on_plain_tcp_service_fails_cleanly() -> None:
    async def handle(reader, writer):
        writer.write(b"HTTP/1.0 400 Bad Request\r\n\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        info = await tls.scan_tls("localhost", port, timeout=2, connect_host="127.0.0.1")
    assert info["reachable"] is False


async def test_port_scan_finds_open_ports_and_banners() -> None:
    async def banner(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
        await writer.drain()
        await asyncio.sleep(0.1)
        writer.close()

    async def silent(reader, writer):
        await asyncio.sleep(1.5)
        writer.close()

    s1 = await asyncio.start_server(banner, "127.0.0.1", 0)
    s2 = await asyncio.start_server(silent, "127.0.0.1", 0)
    p1, p2 = s1.sockets[0].getsockname()[1], s2.sockets[0].getsockname()[1]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
    async with s1, s2:
        result = await ports.scan_ports("127.0.0.1", [p1, p2, closed], timeout=1)
    found = {p["port"]: p for p in result["open"]}
    assert set(found) == {p1, p2}
    assert found[p1]["banner"].startswith("SSH-2.0")
    assert found[p2]["banner"] is None
    assert result["scanned"] == 3


async def test_port_scan_deduplicates_and_defaults() -> None:
    result = await ports.scan_ports("127.0.0.1", [1, 1, 1], timeout=0.2)
    assert result["scanned"] == 1
    assert len(ports.COMMON_PORTS) >= 20
