"""Relational models for assets, assessments, evidence, and findings.

Design notes for future features:
- Evidence rows are append-only per assessment (historical snapshots preserved).
- Findings can link to many evidence records via finding_evidence.
- Fingerprints enable change detection without mutating prior rows.
- No advanced risk scoring yet — severity/confidence are explicit fields only.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON

from app.database.base import Base


def _uuid() -> str:
    return str(uuid.uuid4())


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    hostname: Mapped[str] = mapped_column(String(253), unique=True, nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False, default="hostname")
    authorization_scope: Mapped[str] = mapped_column(String(253), nullable=False)
    first_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    assessments: Mapped[list[Assessment]] = relationship(back_populates="asset")
    findings: Mapped[list[Finding]] = relationship(back_populates="asset")
    evidence_records: Mapped[list[Evidence]] = relationship(back_populates="asset")


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    collection_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="dns_only")
    error_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    asset: Mapped[Asset] = relationship(back_populates="assessments")
    evidence_records: Mapped[list[Evidence]] = relationship(back_populates="assessment")


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (
        Index("ix_evidence_asset_type", "asset_id", "evidence_type"),
        Index("ix_evidence_fingerprint", "fingerprint"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    collector_name: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    # Structured payload — never treated as a confirmed vulnerability by itself.
    value: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    collection_status: Mapped[str] = mapped_column(String(32), nullable=False)
    observation_kind: Mapped[str] = mapped_column(String(32), nullable=False, default="observed")
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="surfacewatch")
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)

    assessment: Mapped[Assessment] = relationship(back_populates="evidence_records")
    asset: Mapped[Asset] = relationship(back_populates="evidence_records")
    finding_links: Mapped[list[FindingEvidence]] = relationship(back_populates="evidence")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("asset_id", "category", "title", name="uq_finding_asset_category_title"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="info")
    confidence_status: Mapped[str] = mapped_column(String(32), nullable=False, default="contextual")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    remediation_guidance: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    first_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    asset: Mapped[Asset] = relationship(back_populates="findings")
    evidence_links: Mapped[list[FindingEvidence]] = relationship(back_populates="finding")


class FindingEvidence(Base):
    """Many-to-many link allowing findings to cite multiple evidence records."""

    __tablename__ = "finding_evidence"
    __table_args__ = (
        UniqueConstraint("finding_id", "evidence_id", name="uq_finding_evidence"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True
    )

    finding: Mapped[Finding] = relationship(back_populates="evidence_links")
    evidence: Mapped[Evidence] = relationship(back_populates="finding_links")


class ScanRun(Base):
    """A full attack-surface scan (v2). Stores the complete, reportable result.

    Evidence for the root host is also written to the Day 1 ``evidence`` table via an
    ``Assessment`` row, and findings are synced into ``findings`` so their lifecycle
    (open -> resolved -> reopened) is tracked across scans.
    """

    __tablename__ = "scan_runs"
    __table_args__ = (Index("ix_scan_runs_target_started", "target", "started_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    target: Mapped[str] = mapped_column(String(253), nullable=False)
    asset_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assessment_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    risk_score: Mapped[Optional[int]] = mapped_column(nullable=True)
    grade: Mapped[Optional[str]] = mapped_column(String(2), nullable=True)
    counts: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    asset_count: Mapped[int] = mapped_column(nullable=False, default=0)
    options: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    result: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    lab: Mapped[bool] = mapped_column(nullable=False, default=False)
