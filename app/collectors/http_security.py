"""HTTP security configuration collector.

Absent security headers are recorded as MISSING contextual observations —
never silently upgraded to confirmed exploitable vulnerabilities.

Live HTTP is disabled by default. Fixture mode uses controlled responses for
tests and demos. When live mode is enabled, redirects are not followed,
TLS verification stays on, and response size/time are bounded.
"""

from __future__ import annotations

from typing import Any, Mapping

import httpx

from app.core.config import Settings, get_settings
from app.core.destination_safety import DestinationSafetyError, resolve_and_validate_hostname
from app.core.logging import get_logger
from app.schemas.evidence import CollectionStatus, EvidenceRecord, ObservationKind
from app.services.evidence import make_evidence

logger = get_logger(__name__)

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

# Headers that have partial browser-equivalent protections (CSP frame-ancestors
# can overlap X-Frame-Options). Recorded as derived context, not "safe".
EQUIVALENT_NOTES = {
    "x-frame-options": "CSP frame-ancestors may provide overlapping clickjacking protection",
}


def read_limited(response: httpx.Response, max_bytes: int) -> bytes:
    """Read at most ``max_bytes`` from a streamed response."""
    chunks: list[bytes] = []
    size = 0
    for chunk in response.iter_bytes():
        chunks.append(chunk)
        size += len(chunk)
        if size >= max_bytes:
            break
    return b"".join(chunks)[:max_bytes]


class HttpSecurityCollector:
    """Analyze HTTP security-relevant response metadata."""

    name = "http_security"

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        live: bool = False,
        fixture_response: Mapping[str, Any] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.live = live
        self.fixture_response = fixture_response
        self.transport = transport

    def collect(self, hostname: str) -> list[EvidenceRecord]:
        if self.fixture_response is not None:
            return self._from_response_dict(hostname, dict(self.fixture_response), source="http_fixture")

        if not self.live:
            return [
                make_evidence(
                    collector_name=self.name,
                    evidence_type="http_security_overview",
                    value={
                        "domain": hostname,
                        "message": "Live HTTP collection disabled",
                        "enable_live_http": self.settings.enable_live_http,
                    },
                    collection_status=CollectionStatus.DISABLED,
                    observation_kind=ObservationKind.MISSING,
                    source="http_collector",
                    error_message="ENABLE_LIVE_HTTP=false",
                )
            ]

        if not self.settings.enable_live_http:
            return [
                make_evidence(
                    collector_name=self.name,
                    evidence_type="http_security_overview",
                    value={
                        "domain": hostname,
                        "message": "Live HTTP requested but globally disabled",
                    },
                    collection_status=CollectionStatus.BLOCKED,
                    observation_kind=ObservationKind.ERROR,
                    source="http_collector",
                    error_message="Live HTTP is disabled in configuration",
                )
            ]

        return self._collect_live(hostname)

    def _collect_live(self, hostname: str) -> list[EvidenceRecord]:
        # Resolve once and validate every address; the request below is pinned to it.
        try:
            endpoints = resolve_and_validate_hostname(hostname)
        except DestinationSafetyError as exc:
            return [
                make_evidence(
                    collector_name=self.name,
                    evidence_type="http_security_overview",
                    value={"domain": hostname, "blocked_reason": str(exc)},
                    collection_status=CollectionStatus.BLOCKED,
                    observation_kind=ObservationKind.ERROR,
                    source="http_collector",
                    error_message=str(exc),
                )
            ]

        # Connection pinning (issue #3): connect to the address that was just
        # validated instead of letting the HTTP client resolve the name again.
        # The hostname still travels in the Host header and TLS SNI, so certificate
        # verification is performed against the real hostname.
        pinned_ip = endpoints[0].ip_address
        ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
        url = f"https://{hostname}/"
        pinned_url = f"https://{ip_host}/"
        timeout = httpx.Timeout(self.settings.scan_timeout_seconds)
        limits = httpx.Limits(max_connections=1, max_keepalive_connections=0)
        client_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "limits": limits,
            "follow_redirects": False,
            "verify": True,
            "trust_env": False,  # ignore HTTP(S)_PROXY from environment
        }
        if self.transport is not None:
            client_kwargs["transport"] = self.transport

        try:
            with httpx.Client(**client_kwargs) as client:
                request = client.build_request(
                    "GET",
                    pinned_url,
                    headers={"User-Agent": f"SurfaceWatch/{self.settings.app_version}", "Host": hostname},
                    extensions={"sni_hostname": hostname},
                )
                response = client.send(request, stream=True)
                try:
                    # Bound body consumption: stop reading at MAX_RESPONSE_BYTES so a
                    # hostile target cannot make us download an unbounded body.
                    body = read_limited(response, self.settings.max_response_bytes)
                finally:
                    response.close()
                payload = {
                    "domain": hostname,
                    "url": url,
                    "status_code": response.status_code,
                    "https_available": True,
                    "server": response.headers.get("server"),
                    "headers": {k.lower(): v for k, v in response.headers.items()},
                    "body_bytes_read": len(body),
                    "redirect_location": response.headers.get("location"),
                    "validated_endpoints": [
                        {"ip": e.ip_address, "family": e.family, "risk": e.risk.value}
                        for e in endpoints
                    ],
                    "connection_pinning": "pinned",
                    "connected_ip": pinned_ip,
                }
                return self._from_response_dict(hostname, payload, source="http_live")
        except httpx.TimeoutException:
            return [
                make_evidence(
                    collector_name=self.name,
                    evidence_type="http_security_overview",
                    value={"domain": hostname, "https_available": False},
                    collection_status=CollectionStatus.TIMEOUT,
                    observation_kind=ObservationKind.ERROR,
                    source="http_collector",
                    error_message="HTTP request timed out",
                )
            ]
        except Exception as exc:  # noqa: BLE001
            logger.exception("HTTP collection failure for %s", hostname)
            return [
                make_evidence(
                    collector_name=self.name,
                    evidence_type="http_security_overview",
                    value={"domain": hostname, "https_available": False},
                    collection_status=CollectionStatus.ERROR,
                    observation_kind=ObservationKind.ERROR,
                    source="http_collector",
                    error_message=str(exc),
                )
            ]

    def _from_response_dict(
        self,
        hostname: str,
        payload: dict[str, Any],
        *,
        source: str,
    ) -> list[EvidenceRecord]:
        headers = {str(k).lower(): str(v) for k, v in (payload.get("headers") or {}).items()}
        status_code = int(payload.get("status_code", 0))
        overview = make_evidence(
            collector_name=self.name,
            evidence_type="http_security_overview",
            value={
                "domain": hostname,
                "status_code": status_code,
                "https_available": bool(payload.get("https_available", True)),
                "server": headers.get("server") or payload.get("server"),
                "redirect_location": headers.get("location") or payload.get("redirect_location"),
                "connection_pinning": payload.get("connection_pinning", "fixture"),
                "validated_endpoints": payload.get("validated_endpoints", []),
            },
            collection_status=CollectionStatus.SUCCESS,
            observation_kind=ObservationKind.OBSERVED,
            source=source,
        )
        records: list[EvidenceRecord] = [overview]

        for header in SECURITY_HEADERS:
            present = header in headers and bool(headers[header].strip())
            if present:
                records.append(
                    make_evidence(
                        collector_name=self.name,
                        evidence_type=f"http_header_{header.replace('-', '_')}",
                        value={
                            "domain": hostname,
                            "header": header,
                            "present": True,
                            "value": headers[header][:512],
                        },
                        collection_status=CollectionStatus.SUCCESS,
                        observation_kind=ObservationKind.OBSERVED,
                        source=source,
                    )
                )
            else:
                note = EQUIVALENT_NOTES.get(header)
                records.append(
                    make_evidence(
                        collector_name=self.name,
                        evidence_type=f"http_header_{header.replace('-', '_')}",
                        value={
                            "domain": hostname,
                            "header": header,
                            "present": False,
                            "interpretation": (
                                "Absent header is a contextual observation, "
                                "not a confirmed exploitable vulnerability"
                            ),
                            "equivalent_protection_note": note,
                        },
                        collection_status=CollectionStatus.NOT_FOUND,
                        observation_kind=ObservationKind.MISSING,
                        source=source,
                    )
                )
        return records


# Controlled fixture used by demos/tests — never claimed as a live assessment.
DEMO_FIXTURE_RESPONSE: dict[str, Any] = {
    "status_code": 200,
    "https_available": True,
    "server": "fixture-server",
    "headers": {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        # Intentionally omit x-frame-options and permissions-policy
    },
}
