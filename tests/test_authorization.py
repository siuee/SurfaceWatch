"""Authorization policy tests."""

from __future__ import annotations

import pytest

from app.core.authorization import AuthorizationError, authorize_domain
from app.core.config import Settings


def _settings(**kwargs) -> Settings:
    base = {
        "authorized_domains": ["example.com", "www.example.com"],
        "allow_subdomains": False,
        "enable_live_http": False,
        "environment": "test",
    }
    base.update(kwargs)
    return Settings(**base)


def test_unauthorized_domain_rejection() -> None:
    with pytest.raises(AuthorizationError):
        authorize_domain("evil.example.net", _settings())


def test_exact_authorized_domain() -> None:
    decision = authorize_domain("www.example.com", _settings())
    assert decision.allowed is True
    assert decision.reason == "exact_match"


def test_lookalike_domain_rejection() -> None:
    with pytest.raises(AuthorizationError):
        authorize_domain("example.com.attacker.test", _settings(authorized_domains=["example.com"]))


def test_subdomain_denied_by_default() -> None:
    with pytest.raises(AuthorizationError):
        authorize_domain("api.example.com", _settings(allow_subdomains=False))


def test_explicit_subdomain_scope_policy() -> None:
    decision = authorize_domain(
        "api.example.com",
        _settings(authorized_domains=["example.com"], allow_subdomains=True),
    )
    assert decision.allowed is True
    assert decision.matched_scope == "example.com"
    assert decision.reason == "subdomain_of_authorized_apex"


def test_empty_authorized_list_denies_all() -> None:
    with pytest.raises(AuthorizationError):
        authorize_domain("example.com", _settings(authorized_domains=[]))
