"""Strict domain normalization and hostname validation.

Security concepts taught here:
- Attack surface tools must treat every hostname as hostile until proven in-scope.
- Normalization prevents bypasses via case, trailing dots, Unicode lookalikes,
  scheme prefixes, paths, ports, and embedded credentials.
- Rejecting IP literals blocks many SSRF shortcuts that skip DNS authorization.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

# RFC 1123 hostname labels: letters/digits/hyphen, no leading/trailing hyphen.
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAX_HOSTNAME_LEN = 253


class DomainValidationError(ValueError):
    """Raised when a candidate hostname fails validation."""


@dataclass(frozen=True, slots=True)
class NormalizedDomain:
    """Canonical representation of an authorized assessment target hostname."""

    hostname: str
    labels: tuple[str, ...]

    @property
    def apex_candidate(self) -> str:
        """Best-effort apex (last two labels) for policy messaging only."""
        if len(self.labels) >= 2:
            return ".".join(self.labels[-2:])
        return self.hostname


def _strip_wrapping(value: str) -> str:
    return value.strip().strip("'\"")


def _reject_if_url_like(raw: str) -> None:
    lowered = raw.lower()
    if "://" in raw:
        raise DomainValidationError("URL schemes are not allowed; provide a hostname only")
    if "@" in raw:
        raise DomainValidationError("Embedded credentials or userinfo are not allowed")
    if "/" in raw or "\\" in raw:
        raise DomainValidationError("URL paths or separators are not allowed")
    if "?" in raw or "#" in raw:
        raise DomainValidationError("Query strings and fragments are not allowed")
    if lowered.startswith(("http:", "https:", "ftp:", "file:")):
        raise DomainValidationError("URL schemes are not allowed; provide a hostname only")


def _reject_ip_literal(hostname: str) -> None:
    candidate = hostname
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return
    raise DomainValidationError("IP literals are not allowed as assessment targets")


def _has_confusable_characters(hostname: str) -> bool:
    """Detect non-ASCII / confusable characters that enable lookalike domains."""
    for char in hostname:
        if ord(char) > 127:
            return True
        # Disallow characters that survive lowercasing but are not LDH.
        category = unicodedata.category(char)
        if category.startswith("C"):
            return True
    return False


def normalize_domain(raw_input: str) -> NormalizedDomain:
    """Normalize and validate a user-supplied domain string.

    Accepted form: exact hostname only, e.g. ``www.example.com``.
    Rejects: schemes, paths, ports mixed into paths, credentials, IPs,
    empty labels, underscores, Unicode lookalikes, and oversized names.
    """
    if raw_input is None:
        raise DomainValidationError("Domain is required")

    raw = _strip_wrapping(str(raw_input))
    if not raw:
        raise DomainValidationError("Domain is required")

    _reject_if_url_like(raw)

    # Ports are allowed only as hostname:port; strip and discard for assessment
    # identity — Day 1 assessments are hostname-scoped, not port-scoped.
    if raw.count(":") == 1 and not raw.startswith("["):
        host_part, port_part = raw.rsplit(":", 1)
        if port_part.isdigit():
            raw = host_part
        else:
            raise DomainValidationError("Invalid hostname:port format")

    # Guard against accidental URL parsing leftovers.
    parsed = urlsplit(f"//{raw}")
    if parsed.username or parsed.password or parsed.path not in {"", "/"}:
        raise DomainValidationError("Malformed hostname input")

    hostname = raw.strip().lower().rstrip(".")
    if not hostname:
        raise DomainValidationError("Domain is required")

    if len(hostname) > _MAX_HOSTNAME_LEN:
        raise DomainValidationError("Hostname exceeds maximum length")

    if _has_confusable_characters(hostname):
        raise DomainValidationError(
            "Non-ASCII or confusable characters are not allowed; use LDH hostnames"
        )

    _reject_ip_literal(hostname)

    labels = tuple(hostname.split("."))
    if any(label == "" for label in labels):
        raise DomainValidationError("Hostname contains empty labels")
    if len(labels) < 2:
        raise DomainValidationError("Hostname must include a domain and TLD")

    for label in labels:
        if len(label) > 63:
            raise DomainValidationError("Hostname label exceeds 63 characters")
        if not _LABEL_RE.match(label):
            raise DomainValidationError(f"Invalid hostname label: {label}")

    return NormalizedDomain(hostname=hostname, labels=labels)
