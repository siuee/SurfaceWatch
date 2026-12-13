"""Scan-target authorization shared by the scan engine, API and CLI.

Wraps the Day 1 deny-by-default policy (:mod:`app.core.authorization`) and adds the
optional built-in lab target ("localhost"), which is only accepted when
``ENABLE_LAB_TARGET=true`` and is always pinned to 127.0.0.1.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.authorization import AuthorizationError, authorize_domain
from app.core.config import Settings
from app.core.domain import DomainValidationError

LAB_HOSTNAME = "localhost"


@dataclass(frozen=True)
class ScanTarget:
    hostname: str
    matched_scope: str
    lab: bool = False


def authorize_scan_target(raw: object, settings: Settings) -> ScanTarget:
    """Return an authorized target or raise DomainValidationError / AuthorizationError."""
    candidate = str(raw if raw is not None else "").strip().lower().rstrip(".")
    if candidate == LAB_HOSTNAME:
        if not settings.enable_lab_target:
            raise AuthorizationError(
                "The local lab target is disabled. Set ENABLE_LAB_TARGET=true to practise against it."
            )
        return ScanTarget(hostname=LAB_HOSTNAME, matched_scope=LAB_HOSTNAME, lab=True)
    decision = authorize_domain(str(raw if raw is not None else ""), settings)
    return ScanTarget(hostname=decision.hostname, matched_scope=decision.matched_scope or decision.hostname)


def is_authorized_host(hostname: str, settings: Settings) -> bool:
    """True when ``hostname`` may be actively assessed under the current policy."""
    try:
        target = authorize_scan_target(hostname, settings)
    except (DomainValidationError, AuthorizationError):
        return False
    return not target.lab or hostname == LAB_HOSTNAME
