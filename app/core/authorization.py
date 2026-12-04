"""Deny-by-default target authorization.

Cybersecurity concept: authorization scope is separate from DNS discovery.
Finding a CNAME or A record must never silently expand the assessment scope.
Operators must explicitly list authorized hostnames (and optionally enable
subdomain policy for listed apex domains).
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.config import Settings
from app.core.domain import DomainValidationError, NormalizedDomain, normalize_domain


class AuthorizationError(PermissionError):
    """Raised when a target is valid syntactically but not in authorized scope."""


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """Result of an authorization check."""

    allowed: bool
    hostname: str
    matched_scope: str | None
    reason: str


def _is_subdomain_of(hostname: str, parent: str) -> bool:
    return hostname == parent or hostname.endswith("." + parent)


def authorize_domain(raw_domain: str, settings: Settings) -> AuthorizationDecision:
    """Validate input then enforce explicit authorization policy."""
    try:
        normalized = normalize_domain(raw_domain)
    except DomainValidationError as exc:
        raise DomainValidationError(str(exc)) from exc

    return authorize_normalized(normalized, settings)


def authorize_normalized(
    domain: NormalizedDomain,
    settings: Settings,
) -> AuthorizationDecision:
    """Authorize an already-normalized domain against settings policy."""
    authorized = settings.authorized_domains
    if not authorized:
        raise AuthorizationError(
            "No domains are authorized. Set AUTHORIZED_DOMAINS explicitly."
        )

    hostname = domain.hostname

    # Exact match always wins.
    if hostname in authorized:
        return AuthorizationDecision(
            allowed=True,
            hostname=hostname,
            matched_scope=hostname,
            reason="exact_match",
        )

    # Lookalike / sibling rejection: example.com does not authorize example.com.evil.test
    # unless ALLOW_SUBDOMAINS is true AND example.com is listed.
    if settings.allow_subdomains:
        for scope in authorized:
            if _is_subdomain_of(hostname, scope):
                return AuthorizationDecision(
                    allowed=True,
                    hostname=hostname,
                    matched_scope=scope,
                    reason="subdomain_of_authorized_apex",
                )

    # Explicit lookalike messaging for common bypass attempts.
    for scope in authorized:
        if scope in hostname and hostname != scope and not _is_subdomain_of(hostname, scope):
            raise AuthorizationError(
                f"Lookalike or unrelated hostname rejected: '{hostname}' "
                f"is not authorized under '{scope}'"
            )
        if hostname in scope and hostname != scope:
            raise AuthorizationError(
                f"Partial hostname match is insufficient: '{hostname}' "
                f"does not authorize or match scope '{scope}'"
            )

    raise AuthorizationError(
        f"Domain '{hostname}' is not in AUTHORIZED_DOMAINS "
        f"(allow_subdomains={settings.allow_subdomains})"
    )
