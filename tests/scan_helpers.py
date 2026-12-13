"""Shared helpers for engine / API tests: fake collectors and a lab fixture."""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.core.destination_safety import DestinationSafetyError


def settings(**overrides) -> Settings:
    base: dict[str, Any] = {
        "environment": "test",
        "authorized_domains": ["example.com"],
        "allow_subdomains": True,
        "enable_live_http": True,
        "enable_ct_logs": False,
        "enable_lab_target": True,
        "scan_timeout_seconds": 2.0,
        "max_concurrent_collections": 2,
    }
    base.update(overrides)
    return Settings(**base)


def fake_dns(hostname: str) -> dict[str, Any]:
    return {"domain": hostname, "records": {"A": ["93.184.216.34"], "MX": ["10 mx.example.com"]},
            "spf": None, "spf_count": 0, "dmarc": None, "error": None, "evidence": []}


def fake_resolver(table: dict[str, list[str]]):
    def resolve(host: str) -> list[str]:
        if host not in table:
            raise DestinationSafetyError(f"DNS resolution failed for '{host}'")
        return table[host]
    return resolve


async def fake_subdomains(domain, resolve, use_ct=True, limit=25):
    return {
        "live": [
            {"name": f"www.{domain}", "addresses": ["93.184.216.35"], "sources": ["common-name"]},
            {"name": f"intranet.{domain}", "addresses": ["10.1.2.3"], "sources": ["certificate-transparency"]},
        ],
        "historical": [{"name": f"old.{domain}", "addresses": [], "sources": ["certificate-transparency"]}],
        "truncated": False, "candidates_checked": 3, "notes": ["crt.sh unavailable: ConnectTimeout"],
    }


def make_web(calls: list):
    async def web(pin, pin_lookup, **kwargs):
        calls.append((pin.hostname, pin.primary))
        return {"host": pin.hostname, "errors": [], "services": [{
            "url": f"https://{pin.hostname}/", "scheme": "https", "host": pin.hostname, "port": 443, "reachable": True,
            "status_code": 200, "final_url": f"https://{pin.hostname}/", "headers": {"server": "nginx/1.18.0"},
            "server": "nginx/1.18.0", "powered_by": None, "title": "<script>alert(1)</script>",
            "body_sample": "", "missing_headers": ["strict-transport-security"], "cookies": [], "cors": {},
            "exposures": {"exposed": {}, "info": {"security_txt": True}}, "redirect_chain": [],
        }]}
    return web


async def fake_tls(host, port, timeout, connect_host=None):
    return {"host": host, "port": port, "reachable": True, "protocol": "TLSv1.3", "trusted": True,
            "legacy_tls": False, "connect_host": connect_host,
            "certificate": {"expired": False, "days_remaining": 90, "hostname_match": True, "self_signed": False,
                            "issuer_cn": "Test CA", "key_type": "EC", "key_size": 256, "signature_hash": "sha256",
                            "not_after": "2030-01-01"}}


async def fake_ports(ip, port_list=None):
    return {"host": ip, "scanned": 3, "open": [{"port": 443, "service": "https", "banner": None},
                                                {"port": 6379, "service": "redis", "banner": None}]}
