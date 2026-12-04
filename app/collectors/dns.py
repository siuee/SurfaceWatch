"""DNS intelligence collector.

Important: DNS results discover infrastructure but do NOT authorize additional
network destinations. A newly observed CNAME target is inventory evidence only.
"""

from __future__ import annotations

from typing import Callable

import dns.exception
import dns.resolver

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.schemas.evidence import CollectionStatus, ObservationKind
from app.services.evidence import make_evidence
from app.schemas.evidence import EvidenceRecord

logger = get_logger(__name__)

DEFAULT_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


class DnsCollector:
    """Modular DNS collector returning structured EvidenceRecord objects."""

    name = "dns"

    def __init__(
        self,
        settings: Settings | None = None,
        resolver_factory: Callable[[], dns.resolver.Resolver] | None = None,
        record_types: tuple[str, ...] = DEFAULT_RECORD_TYPES,
    ) -> None:
        self.settings = settings or get_settings()
        self._resolver_factory = resolver_factory or self._default_resolver
        self.record_types = record_types

    def _default_resolver(self) -> dns.resolver.Resolver:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = self.settings.scan_timeout_seconds
        resolver.timeout = min(2.0, self.settings.scan_timeout_seconds)
        return resolver

    def collect(self, hostname: str) -> list[EvidenceRecord]:
        records: list[EvidenceRecord] = []
        resolver = self._resolver_factory()
        for rtype in self.record_types:
            records.append(self._query(resolver, hostname, rtype))
        return records

    def _query(
        self,
        resolver: dns.resolver.Resolver,
        hostname: str,
        rtype: str,
    ) -> EvidenceRecord:
        try:
            answer = resolver.resolve(hostname, rtype)
            values = sorted(str(rr).rstrip(".") for rr in answer)
            return make_evidence(
                collector_name=self.name,
                evidence_type=f"dns_{rtype.lower()}",
                value={
                    "domain": hostname,
                    "record_type": rtype,
                    "records": values,
                },
                collection_status=CollectionStatus.SUCCESS,
                observation_kind=ObservationKind.OBSERVED,
                source="dns_resolver",
            )
        except dns.resolver.NXDOMAIN:
            return make_evidence(
                collector_name=self.name,
                evidence_type=f"dns_{rtype.lower()}",
                value={"domain": hostname, "record_type": rtype, "records": []},
                collection_status=CollectionStatus.NXDOMAIN,
                observation_kind=ObservationKind.MISSING,
                source="dns_resolver",
                error_message="NXDOMAIN",
            )
        except dns.resolver.NoAnswer:
            return make_evidence(
                collector_name=self.name,
                evidence_type=f"dns_{rtype.lower()}",
                value={"domain": hostname, "record_type": rtype, "records": []},
                collection_status=CollectionStatus.NOT_FOUND,
                observation_kind=ObservationKind.MISSING,
                source="dns_resolver",
                error_message="NoAnswer",
            )
        except dns.resolver.NoNameservers as exc:
            return make_evidence(
                collector_name=self.name,
                evidence_type=f"dns_{rtype.lower()}",
                value={"domain": hostname, "record_type": rtype, "records": []},
                collection_status=CollectionStatus.RESOLVER_ERROR,
                observation_kind=ObservationKind.ERROR,
                source="dns_resolver",
                error_message=f"NoNameservers: {exc}",
            )
        except dns.exception.Timeout:
            return make_evidence(
                collector_name=self.name,
                evidence_type=f"dns_{rtype.lower()}",
                value={"domain": hostname, "record_type": rtype, "records": []},
                collection_status=CollectionStatus.TIMEOUT,
                observation_kind=ObservationKind.ERROR,
                source="dns_resolver",
                error_message="DNS query timed out",
            )
        except Exception as exc:  # noqa: BLE001 — collectors must never crash assessments
            logger.exception("DNS collection failure for %s %s", hostname, rtype)
            return make_evidence(
                collector_name=self.name,
                evidence_type=f"dns_{rtype.lower()}",
                value={"domain": hostname, "record_type": rtype, "records": []},
                collection_status=CollectionStatus.ERROR,
                observation_kind=ObservationKind.ERROR,
                source="dns_resolver",
                error_message=str(exc),
            )
