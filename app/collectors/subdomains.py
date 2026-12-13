"""Passive + light active subdomain discovery.

* Passive: certificate transparency logs via crt.sh (no packets sent to the target).
* Active (light): resolve a short list of very common hostnames.

Every candidate is filtered so only names *under the scanned domain* are kept, then
validated by resolving it. Unresolvable names are reported as "historical".

Discovery is inventory only: a discovered name is never scanned unless it is also
authorized by policy (AUTHORIZED_DOMAINS / ALLOW_SUBDOMAINS).
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable

import httpx

from app.core.domain import DomainValidationError, normalize_domain

COMMON_PREFIXES = [
    "www", "api", "app", "dev", "staging", "test", "beta", "admin", "portal", "mail",
    "webmail", "vpn", "remote", "sso", "auth", "login", "cdn", "static", "docs", "blog",
    "shop", "status", "git", "gitlab", "jenkins", "grafana", "kibana", "m", "ftp", "intranet",
]

CRT_SH_URL = "https://crt.sh/"


def filter_candidates(names: list[str], domain: str) -> list[str]:
    """Normalise names, strip wildcards and keep only proper subdomains of ``domain``."""
    found: list[str] = []
    for raw in names:
        for piece in str(raw).splitlines():
            name = piece.strip().lower()
            if name.startswith("*."):
                name = name[2:]
            try:
                name = normalize_domain(name).hostname
            except DomainValidationError:
                continue
            if name != domain and name.endswith("." + domain) and name not in found:
                found.append(name)
    return sorted(found)


async def query_crtsh(domain: str, client: httpx.AsyncClient, timeout: float = 15.0) -> tuple[list[str], str | None]:
    try:
        response = await client.get(
            CRT_SH_URL, params={"q": f"%.{domain}", "output": "json"}, timeout=timeout
        )
        if response.status_code != 200:
            return [], f"crt.sh returned HTTP {response.status_code}"
        data = response.json()
        if not isinstance(data, list):
            return [], "crt.sh returned unexpected data"
        names = []
        for entry in data:
            if isinstance(entry, dict):
                names.append(str(entry.get("name_value", "")))
                names.append(str(entry.get("common_name", "")))
        return filter_candidates(names, domain), None
    except (httpx.HTTPError, ValueError) as error:
        return [], f"crt.sh unavailable: {type(error).__name__}"


async def discover_subdomains(
    domain: str,
    resolve: Callable[[str], Awaitable[list[str]]],
    *,
    use_ct: bool = True,
    use_common: bool = True,
    limit: int = 25,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    sources: dict[str, set[str]] = {}
    notes: list[str] = []

    if use_ct:
        own_client = client is None
        client = client or httpx.AsyncClient(headers={"User-Agent": "SurfaceWatch/1.0"})
        try:
            ct_names, error = await query_crtsh(domain, client)
        finally:
            if own_client:
                await client.aclose()
        if error:
            notes.append(error)
        for name in ct_names:
            sources.setdefault(name, set()).add("certificate-transparency")

    if use_common:
        for prefix in COMMON_PREFIXES:
            sources.setdefault(f"{prefix}.{domain}", set()).add("common-name")

    candidates = sorted(sources)
    semaphore = asyncio.Semaphore(20)

    async def check(name: str) -> tuple[str, list[str]]:
        async with semaphore:
            try:
                return name, await resolve(name)
            except Exception:  # resolver failures must never kill the scan
                return name, []

    resolved = await asyncio.gather(*(check(n) for n in candidates))
    live, historical = [], []
    for name, addresses in resolved:
        entry = {"name": name, "addresses": addresses, "sources": sorted(sources[name])}
        if addresses:
            live.append(entry)
        elif "certificate-transparency" in sources[name]:
            historical.append(entry)
    truncated = len(live) > limit
    return {
        "live": live[:limit],
        "historical": historical[:limit],
        "truncated": truncated,
        "candidates_checked": len(candidates),
        "notes": notes,
    }
