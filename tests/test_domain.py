"""Domain normalization and rejection tests."""

from __future__ import annotations

import pytest

from app.core.domain import DomainValidationError, normalize_domain


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Example.COM", "example.com"),
        ("www.example.com.", "www.example.com"),
        ("  WWW.Example.Com  ", "www.example.com"),
    ],
)
def test_valid_domain_normalization(raw: str, expected: str) -> None:
    assert normalize_domain(raw).hostname == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "localhost",
        "http://example.com",
        "https://example.com/path",
        "example.com/admin",
        "user:pass@example.com",
        "example.com?q=1",
        "example.com#frag",
        "127.0.0.1",
        "[::1]",
        "169.254.169.254",
        "exa_mple.com",
        "example..com",
        "-example.com",
        "пример.com",  # non-ASCII lookalike path
        "file://etc/passwd",
    ],
)
def test_invalid_domain_rejection(raw: str) -> None:
    with pytest.raises(DomainValidationError):
        normalize_domain(raw)
