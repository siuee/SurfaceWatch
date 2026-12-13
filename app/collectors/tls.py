"""TLS certificate and protocol intelligence.

Connections go to the pinned IP (``connect_host``) while the hostname is sent as
SNI and used for certificate hostname matching.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import ssl
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID


def _name(name: x509.Name, oid) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value) if values else None


def hostname_matches(hostname: str, patterns: list[str]) -> bool:
    hostname = hostname.lower().rstrip(".")
    for pattern in patterns:
        pattern = pattern.lower().rstrip(".")
        if pattern == hostname:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if hostname.endswith(suffix) and "." not in hostname[: -len(suffix)] and hostname[: -len(suffix)]:
                return True
    return False


def key_type(key) -> str:
    """Stable key type name (class names differ between cryptography backends)."""
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    for cls, name in ((rsa.RSAPublicKey, "RSA"), (ec.EllipticCurvePublicKey, "EC"), (dsa.DSAPublicKey, "DSA"),
                      (ed25519.Ed25519PublicKey, "Ed25519"), (ed448.Ed448PublicKey, "Ed448")):
        if isinstance(key, cls):
            return name
    return type(key).__name__


def parse_certificate(der: bytes, hostname: str, now: dt.datetime | None = None) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)
    now = now or dt.datetime.now(dt.timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        sans = san_ext.get_values_for_type(x509.DNSName)
        san_ips = [str(ip) for ip in san_ext.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        sans, san_ips = [], []
    common_name = _name(cert.subject, NameOID.COMMON_NAME)
    names_for_match = sans or ([common_name] if common_name else [])
    key = cert.public_key()
    key_size = getattr(key, "key_size", None)
    sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    return {
        "subject_cn": common_name,
        "issuer_cn": _name(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _name(cert.issuer, NameOID.ORGANIZATION_NAME),
        "self_signed": cert.issuer == cert.subject,
        "sans": sans + san_ips,
        "serial": format(cert.serial_number, "x"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": (not_after - now).days,
        "expired": now > not_after,
        "not_yet_valid": now < not_before,
        "hostname_match": hostname_matches(hostname, names_for_match),
        "key_type": key_type(key),
        "key_size": key_size,
        "signature_hash": sig_hash,
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


async def _handshake(host: str, port: int, context: ssl.SSLContext, timeout: float, server_name: str | None):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=context, server_hostname=server_name), timeout
    )
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        return ssl_obj.getpeercert(binary_form=True), ssl_obj.version(), ssl_obj.cipher()
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            pass


def _insecure_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def _legacy_supported(host: str, port: int, timeout: float, server_name: str | None) -> bool | None:
    """True if the server accepts TLS 1.0/1.1, False if refused, None if we cannot test."""
    context = _insecure_context()
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_1
        context.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        await _handshake(host, port, context, timeout, server_name)
        return True
    except ssl.SSLError as error:
        if "NO_PROTOCOLS_AVAILABLE" in str(error).upper():
            return None  # this machine's OpenSSL cannot speak legacy TLS at all
        return False
    except (OSError, asyncio.TimeoutError):
        return False


async def scan_tls(host: str, port: int = 443, timeout: float = 5.0, connect_host: str | None = None,
                   trust_context: ssl.SSLContext | None = None) -> dict[str, Any]:
    """Inspect the TLS endpoint ``host:port``.

    ``connect_host`` is the validated, pinned IP address to connect to; ``host`` is sent
    as SNI and checked against the certificate.
    """
    target = connect_host or host
    sni = None if _is_ip(host) else host
    result: dict[str, Any] = {"host": host, "port": port, "reachable": False, "error": None}
    try:
        der, version, cipher = await _handshake(target, port, _insecure_context(), timeout, sni)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as error:
        result["error"] = f"{type(error).__name__}: {error}"[:300] or "TLS handshake failed"
        return result
    result["reachable"] = True
    result["protocol"] = version
    result["cipher"] = cipher[0] if cipher else None
    if der:
        try:
            result["certificate"] = parse_certificate(der, host)
        except ValueError as error:
            result["certificate"] = None
            result["error"] = f"Could not parse certificate: {error}"
    # Is the chain trusted by the system trust store?
    context = trust_context or ssl.create_default_context()
    try:
        await _handshake(target, port, context, timeout, sni)
        result["trusted"] = True
        result["trust_error"] = None
    except ssl.SSLCertVerificationError as error:
        result["trusted"] = False
        result["trust_error"] = error.verify_message or str(error)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as error:
        result["trusted"] = False
        result["trust_error"] = str(error)[:200]
    result["legacy_tls"] = await _legacy_supported(target, port, timeout, sni)
    return result


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
