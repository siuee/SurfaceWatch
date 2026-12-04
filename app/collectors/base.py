"""Collector base types."""

from __future__ import annotations

from typing import Protocol

from app.schemas.evidence import EvidenceRecord


class Collector(Protocol):
    name: str

    def collect(self, hostname: str) -> list[EvidenceRecord]:
        """Collect normalized evidence for a hostname."""
        ...
