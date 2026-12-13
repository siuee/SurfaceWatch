"""Schemas for full attack-surface scans (API v2, CLI and reports)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class Severity(StrEnum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


SEVERITY_WEIGHT = {Severity.info: 0, Severity.low: 3, Severity.medium: 8, Severity.high: 18, Severity.critical: 30}
SEVERITY_ORDER = [Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info]


class ScanFinding(BaseModel):
    """An evidence-backed finding: what was observed, why it matters, how to fix it."""

    id: str
    title: str
    severity: Severity
    category: str
    asset: str
    evidence: str
    impact: str
    remediation: str
    confidence: str = "observed"
    references: list[str] = Field(default_factory=list)


class ScanOptions(BaseModel):
    subdomains: bool = True
    http: bool = True
    tls: bool = True
    ports: bool = False
    exposures: bool = True
    max_subdomains: int = Field(default=25, ge=0, le=200)
    port_list: list[int] | None = None
    http_ports: list[int] | None = None

    @field_validator("port_list", "http_ports")
    @classmethod
    def _ports(cls, value: list[int] | None) -> list[int] | None:
        if value is None:
            return None
        if not value:
            return None
        if len(value) > 100:
            raise ValueError("At most 100 ports per scan")
        for port in value:
            if not 1 <= int(port) <= 65535:
                raise ValueError(f"Invalid port {port}")
        return sorted({int(p) for p in value})


class ScanRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=253, examples=["www.example.com"])
    options: ScanOptions = Field(default_factory=ScanOptions)
    authorized: bool = Field(
        default=False,
        description="Caller confirms they own the target or have written permission to test it.",
    )


class ScanSummary(BaseModel):
    id: str
    target: str
    status: str
    started_at: str
    finished_at: str | None = None
    risk_score: int | None = None
    grade: str | None = None
    counts: dict[str, int] = Field(default_factory=dict)
    asset_count: int = 0
    error: str | None = None
    lab: bool = False


class ScanResult(ScanSummary):
    options: dict[str, Any] = Field(default_factory=dict)
    assets: list[dict[str, Any]] = Field(default_factory=list)
    inventory: list[dict[str, Any]] = Field(default_factory=list)
    dns: dict[str, Any] = Field(default_factory=dict)
    findings: list[ScanFinding] = Field(default_factory=list)
    events: list[dict[str, Any]] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
