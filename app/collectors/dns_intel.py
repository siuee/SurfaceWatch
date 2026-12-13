"""DNS intelligence for the scan engine.

Reuses the Day 1 :class:`~app.collectors.dns.DnsCollector` (so every record is also
stored as normalized evidence) and adds CAA/SOA, SPF parsing and the DMARC record.
Also provides a fast async resolver used to validate discovered subdomains.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.collectors.dns import DnsCollector
from app.core.config import Settings
from app.schemas.evidence import CollectionStatus, EvidenceRecord

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA")
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


def clean_txt(value: str) -> str:
    """Join a TXT record that dnspython renders as one or more quoted strings."""
    parts = _QUOTED.findall(value)
    return "".join(parts) if parts else value.strip('"')


def records_from_evidence(evidence: list[EvidenceRecord]) -> tuple[dict[str, list[str]], list[str]]:
    records: dict[str, list[str]] = {}
    statuses: list[str] = []
    for record in evidence:
        rtype = str(record.value.get("record_type", "")).upper()
        values = [str(v) for v in record.value.get("records", [])]
        if rtype == "TXT":
            values = [clean_txt(v) for v in values]
        records[rtype] = values
        statuses.append(record.collection_status.value)
    return records, statuses


def collect_dns(hostname: str, settings: Settings, collector_factory=None) -> dict[str, Any]:
    """Blocking DNS collection (run it in a worker thread). Returns records + evidence."""
    factory = collector_factory or (lambda types: DnsCollector(settings=settings, record_types=types))
    main = factory(RECORD_TYPES).collect(hostname)
    dmarc_evidence = factory(("TXT",)).collect(f"_dmarc.{hostname}")
    records, statuses = records_from_evidence(main)
    dmarc_records, _ = records_from_evidence(dmarc_evidence)

    error = None
    if statuses and all(s == CollectionStatus.NXDOMAIN.value for s in statuses):
        error = "Domain does not exist (NXDOMAIN)"
    elif statuses and all(s in {"timeout", "resolver_error", "error"} for s in statuses):
        error = "DNS resolution failed (timeouts or resolver errors)"

    spf = [t for t in records.get("TXT", []) if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dmarc_records.get("TXT", []) if t.lower().startswith("v=dmarc1")]
    return {
        "domain": hostname,
        "records": records,
        "spf": spf[0] if spf else None,
        "spf_count": len(spf),
        "dmarc": dmarc[0] if dmarc else None,
        "error": error,
        "evidence": main,
    }


def make_async_resolver(timeout: float = 2.0, lifetime: float = 4.0):
    try:
        resolver = dns.asyncresolver.Resolver()
    except dns.resolver.NoResolverConfiguration:  # pragma: no cover - exotic hosts
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = ["1.1.1.1", "9.9.9.9"]
    resolver.timeout = timeout
    resolver.lifetime = lifetime
    return resolver


async def resolve_addresses(name: str, resolver=None) -> list[str]:
    """Resolve A + AAAA for ``name``; returns [] on any DNS failure."""
    resolver = resolver or make_async_resolver()

    async def one(rtype: str) -> list[str]:
        try:
            answer = await resolver.resolve(name, rtype)
            return [r.to_text() for r in answer]
        except (dns.exception.DNSException, OSError):
            return []

    v4, v6 = await asyncio.gather(one("A"), one("AAAA"))
    return v4 + v6
