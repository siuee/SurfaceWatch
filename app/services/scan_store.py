"""Persistence for full scans on top of the Day 1 relational model.

* ``scan_runs`` keeps the complete reportable result of each scan.
* The root host gets an ``Assessment`` row and its evidence goes to ``evidence``.
* Findings are synced into ``findings`` per asset so their lifecycle is tracked:
  a finding not seen in a newer scan becomes ``resolved``; if it returns it is
  ``open`` again (regression).
"""

from __future__ import annotations

import datetime as dt
import functools
import threading
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Assessment, Asset, Finding, ScanRun
from app.schemas.evidence import EvidenceRecord
from app.schemas.scan import ScanResult, ScanSummary
from app.services.evidence import persist_evidence

# Which finding categories each check produces. A previously open finding is only
# marked resolved when the check that produces it actually ran and reached the host,
# so a DNS failure, a blocked host or a disabled check never records a fake fix.
WEB_CATEGORIES = frozenset({"CORS", "Cookies", "Disclosure policy", "Information disclosure", "Outdated software",
                            "Scope", "Security headers", "Transport security"})
EXPOSURE_CATEGORIES = frozenset({"Sensitive file exposure"})
DNS_CATEGORIES = frozenset({"DNS", "Email security"})


def verified_categories(result: ScanResult, host: str) -> frozenset[str]:
    """Finding categories whose absence on ``host`` in this scan is real evidence of a fix."""
    options = result.options or {}
    verified: set[str] = set()
    if host == result.target and result.dns and not result.dns.get("error") and not result.dns.get("lab"):
        verified |= DNS_CATEGORIES
    asset = next((a for a in result.assets if a.get("host") == host), None)
    if asset is None or asset.get("status") != "live":
        return frozenset(verified)  # blocked, unreachable or not assessed: keep findings open
    if options.get("http", True) and asset.get("services"):
        verified |= WEB_CATEGORIES
        if options.get("exposures", True):
            verified |= EXPOSURE_CATEGORIES
    if options.get("tls", True) and asset.get("tls"):
        verified.add("TLS")
    if options.get("ports") and asset.get("ports") is not None:
        verified.add("Exposed services")
    return frozenset(verified)

SessionFactory = Callable[[], Session]


def _parse(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    parsed = dt.datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


def _iso(value: dt.datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:  # SQLite drops tzinfo
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.isoformat(timespec="seconds")


def _summary(row: ScanRun) -> ScanSummary:
    return ScanSummary(id=row.id, target=row.target, status=row.status, started_at=_iso(row.started_at) or "",
                       finished_at=_iso(row.finished_at), risk_score=row.risk_score, grade=row.grade,
                       counts=row.counts or {}, asset_count=row.asset_count or 0, error=row.error, lab=bool(row.lab))


def _locked(method):
    """Serialise store operations. SQLite allows one writer anyway, and with an
    in-memory database all threads share a single connection, where interleaved
    transactions would otherwise see each other's uncommitted work."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


class ScanStore:
    def __init__(self, session_factory: SessionFactory) -> None:
        self.session_factory = session_factory
        self._lock = threading.RLock()

    def _session(self) -> Session:
        return self.session_factory()

    # -- lifecycle ---------------------------------------------------------------
    @_locked
    def create(self, scan_id: str, target: str, options: dict[str, Any], lab: bool) -> ScanSummary:
        with self._session() as session:
            row = ScanRun(id=scan_id, target=target, status="queued", options=options, counts={}, asset_count=0,
                          lab=lab, started_at=dt.datetime.now(dt.timezone.utc))
            session.add(row)
            session.commit()
            return _summary(row)

    @_locked
    def set_status(self, scan_id: str, status: str, error: str | None = None) -> None:
        with self._session() as session:
            row = session.get(ScanRun, scan_id)
            if row is None:
                return
            row.status = status
            if error is not None:
                row.error = error[:2000]
            if status in {"failed", "cancelled", "completed"}:
                row.finished_at = dt.datetime.now(dt.timezone.utc)
            session.commit()

    @_locked
    def complete(self, result: ScanResult, evidence: list[EvidenceRecord]) -> None:
        with self._session() as session:
            row = session.get(ScanRun, result.id)
            if row is None:  # deleted while running
                return
            now = dt.datetime.now(dt.timezone.utc)
            root = self._upsert_asset(session, result.target, result.target, now)
            assessment = Assessment(asset_id=root.id, status="completed", collection_mode="full_scan",
                                    started_at=row.started_at, completed_at=now)
            session.add(assessment)
            session.flush()
            if evidence:
                persist_evidence(session, assessment_id=assessment.id, asset_id=root.id, records=evidence)
            self._sync_findings(session, result, now)
            row.status, row.finished_at = "completed", now
            row.asset_id, row.assessment_id = root.id, assessment.id
            row.risk_score, row.grade, row.counts = result.risk_score, result.grade, result.counts
            row.asset_count = result.asset_count
            result.started_at = _iso(row.started_at) or result.started_at
            result.finished_at = _iso(now)
            row.result = result.model_dump(mode="json")
            session.commit()

    @staticmethod
    def _upsert_asset(session: Session, hostname: str, scope: str, now: dt.datetime) -> Asset:
        asset = session.scalars(select(Asset).where(Asset.hostname == hostname)).first()
        if asset is None:
            asset = Asset(hostname=hostname, asset_type="hostname", authorization_scope=scope,
                          first_observed_at=now, last_observed_at=now)
            session.add(asset)
            session.flush()
        else:
            asset.last_observed_at = now
        return asset

    def _sync_findings(self, session: Session, result: ScanResult, now: dt.datetime) -> None:
        hosts = {a["host"] for a in result.assets} | {result.target}
        by_host: dict[str, list] = {h: [] for h in hosts}
        for finding in result.findings:
            host = next((h for h in sorted(hosts, key=len, reverse=True) if h in finding.asset), result.target)
            by_host.setdefault(host, []).append(finding)
        for host, items in by_host.items():
            asset = self._upsert_asset(session, host, result.target, now)
            seen: set[tuple[str, str]] = set()
            for f in items:
                title = f"{f.title} [{f.asset}]"[:256]
                key = (f.category[:64], title)
                if key in seen:
                    continue
                seen.add(key)
                row = session.scalars(select(Finding).where(Finding.asset_id == asset.id, Finding.category == key[0],
                                                            Finding.title == title)).first()
                if row is None:
                    session.add(Finding(asset_id=asset.id, category=key[0], title=title,
                                        description=f"{f.evidence}\n\nWhy it matters: {f.impact}",
                                        severity=f.severity.value, confidence_status=f.confidence, status="open",
                                        remediation_guidance=f.remediation, first_observed_at=now, last_observed_at=now))
                else:
                    row.status, row.last_observed_at, row.severity = "open", now, f.severity.value
            # Previously open findings (from full scans) that we did not see are resolved, but only
            # for checks that actually completed against this host in this scan.
            verified = verified_categories(result, host)
            open_rows = session.scalars(select(Finding).where(Finding.asset_id == asset.id, Finding.status == "open",
                                                              Finding.title.like("% [%]"))).all()
            for row in open_rows:
                if (row.category, row.title) not in seen and row.category in verified:
                    row.status = "resolved"
        session.flush()

    # -- queries -----------------------------------------------------------------
    @_locked
    def list(self, target: str | None = None, limit: int = 50) -> list[ScanSummary]:
        with self._session() as session:
            stmt = select(ScanRun)
            if target:
                stmt = stmt.where(ScanRun.target == target)
            stmt = stmt.order_by(ScanRun.started_at.desc()).limit(max(1, min(limit, 500)))
            return [_summary(r) for r in session.scalars(stmt).all()]

    @_locked
    def get(self, scan_id: str) -> ScanResult | None:
        with self._session() as session:
            row = session.get(ScanRun, scan_id)
            if row is None:
                return None
            if row.result:
                result = ScanResult.model_validate(row.result)
                result.status = row.status
                return result
            return ScanResult(**_summary(row).model_dump(), options=row.options or {})

    @_locked
    def delete(self, scan_id: str) -> bool:
        with self._session() as session:
            row = session.get(ScanRun, scan_id)
            if row is None:
                return False
            session.delete(row)
            session.commit()
            return True

    @_locked
    def mark_interrupted(self) -> int:
        with self._session() as session:
            rows = session.scalars(select(ScanRun).where(ScanRun.status.in_(["queued", "running"]))).all()
            for row in rows:
                row.status, row.error = "failed", "Interrupted by server restart"
                row.finished_at = dt.datetime.now(dt.timezone.utc)
            session.commit()
            return len(rows)

    @_locked
    def lifecycle(self, hostname: str) -> list[dict[str, Any]]:
        with self._session() as session:
            asset = session.scalars(select(Asset).where(Asset.hostname == hostname)).first()
            if asset is None:
                return []
            rows = session.scalars(select(Finding).where(Finding.asset_id == asset.id)
                                   .order_by(Finding.last_observed_at.desc())).all()
            return [{"title": r.title, "category": r.category, "severity": r.severity, "status": r.status,
                     "confidence": r.confidence_status, "first_observed_at": _iso(r.first_observed_at),
                     "last_observed_at": _iso(r.last_observed_at)} for r in rows]


def diff_scans(old: ScanResult, new: ScanResult) -> dict[str, Any]:
    """Compare two scans of the same target: new / resolved findings and assets."""
    old_f = {f.id: f for f in old.findings}
    new_f = {f.id: f for f in new.findings}
    old_assets = {a["host"] for a in old.assets}
    new_assets = {a["host"] for a in new.assets}
    return {
        "base": old.id,
        "compare": new.id,
        "target": new.target,
        "score_change": (new.risk_score or 0) - (old.risk_score or 0),
        "new_findings": [new_f[i].model_dump(mode="json") for i in sorted(new_f.keys() - old_f.keys())],
        "resolved_findings": [old_f[i].model_dump(mode="json") for i in sorted(old_f.keys() - new_f.keys())],
        "unchanged_findings": len(new_f.keys() & old_f.keys()),
        "new_assets": sorted(new_assets - old_assets),
        "removed_assets": sorted(old_assets - new_assets),
    }
