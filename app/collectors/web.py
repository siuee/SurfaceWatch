"""Live web service assessment over pinned connections (non-intrusive).

For each authorized host it tries HTTPS then HTTP and records the response,
security headers, cookie attributes, CORS behaviour, redirect chain and a few
well-known exposure paths. Every request:

* connects to a *validated, pinned* IP (``Host`` header + TLS SNI carry the name),
* streams at most ``max_bytes`` of the body,
* follows redirects manually and only to authorized hosts, re-pinning each hop.
"""

from __future__ import annotations

import re
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from app.core.pinning import PinnedHost

USER_AGENT = "SurfaceWatch/1.0 (+authorized security assessment)"
MAX_REDIRECTS = 5
PROBE_ORIGIN = "https://surfacewatch-cors-probe.invalid"

PinLookup = Callable[[str], Awaitable[PinnedHost | None]]

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
]

# Each probe validates content so soft-404 pages ("200 OK, not found") do not
# produce false positives.
EXPOSURE_PROBES: list[dict[str, Any]] = [
    {"path": "/.git/HEAD", "key": "git",
     "validate": lambda b: b.lstrip().startswith("ref:") or bool(re.fullmatch(r"[0-9a-f]{40}\s*", b))},
    {"path": "/.env", "key": "env",
     "validate": lambda b: bool(re.search(r"^[A-Z][A-Z0-9_]{2,}=", b, re.M)) and "<html" not in b.lower()},
    {"path": "/server-status", "key": "server-status", "validate": lambda b: "Apache Server Status" in b},
    {"path": "/.DS_Store", "key": "ds_store", "validate": lambda b: b.startswith("\x00\x00\x00\x01Bud1")},
]
INFO_PROBES: list[dict[str, Any]] = [
    {"path": "/robots.txt", "key": "robots",
     "validate": lambda b: bool(re.search(r"(?im)^\s*(user-agent|disallow|allow|sitemap)\s*:", b))},
    {"path": "/.well-known/security.txt", "key": "security_txt",
     "validate": lambda b: bool(re.search(r"(?im)^\s*contact\s*:", b))},
]

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def parse_cookie(header: str) -> dict[str, Any]:
    parts = [p.strip() for p in header.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts and parts[0] else ""
    attrs: dict[str, Any] = {}
    for part in parts[1:]:
        if not part:
            continue
        key, _, value = part.partition("=")
        attrs[key.strip().lower()] = value.strip() if value else True
    samesite = attrs.get("samesite")
    return {
        "name": name,
        "secure": "secure" in attrs,
        "httponly": "httponly" in attrs,
        "samesite": samesite if isinstance(samesite, str) and samesite else None,
    }


def extract_title(body: str) -> str | None:
    match = TITLE_RE.search(body)
    if not match:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:200] or None


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def build_pinned_request(client: httpx.AsyncClient, url: str, pin: PinnedHost,
                         headers: dict[str, str] | None = None) -> httpx.Request:
    """Rewrite ``url`` to the pinned IP while preserving Host header and SNI."""
    parts = urlsplit(url)
    hostname = parts.hostname or pin.hostname
    port = parts.port
    netloc = pin.url_host() + (f":{port}" if port else "")
    ip_url = urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
    host_header = hostname + (f":{port}" if port else "")
    merged = {**(headers or {}), "Host": host_header}
    return client.build_request("GET", ip_url, headers=merged, extensions={"sni_hostname": hostname})


async def fetch(client: httpx.AsyncClient, url: str, pin: PinnedHost, max_bytes: int,
                headers: dict[str, str] | None = None) -> tuple[httpx.Response, str, int]:
    """GET ``url`` through ``pin``; never reads more than ``max_bytes`` of the body."""
    request = build_pinned_request(client, url, pin, headers)
    response = await client.send(request, stream=True, follow_redirects=False)
    chunks: list[bytes] = []
    size = 0
    try:
        async for chunk in response.aiter_bytes():
            chunks.append(chunk)
            size += len(chunk)
            if size >= max_bytes:
                break
    finally:
        await response.aclose()
    raw = b"".join(chunks)[:max_bytes]
    return response, raw.decode(response.encoding or "utf-8", errors="replace"), len(raw)


async def probe_service(client: httpx.AsyncClient, pin: PinnedHost, scheme: str, port: int | None,
                        pin_lookup: PinLookup, max_bytes: int) -> dict[str, Any]:
    host = pin.hostname
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    url = f"{scheme}://{netloc}/"
    result: dict[str, Any] = {"url": url, "scheme": scheme, "host": host, "port": port or default_port,
                              "reachable": False, "status_code": None, "error": None,
                              "connected_ip": pin.primary}
    chain: list[dict[str, Any]] = []
    current, current_pin = url, pin
    response: httpx.Response | None = None
    body = ""
    try:
        for _ in range(MAX_REDIRECTS + 1):
            response, body, _read = await fetch(client, current, current_pin, max_bytes, {"Origin": PROBE_ORIGIN})
            chain.append({"url": current, "status": response.status_code, "ip": current_pin.primary})
            location = response.headers.get("location")
            if not (response.is_redirect and location):
                break
            try:
                target = urljoin(current, location)
                if urlsplit(target).scheme not in {"http", "https"} or not host_of(target):
                    result["redirect_unfollowed"] = location[:300]
                    break
            except ValueError:  # e.g. invalid IPv6 literal in Location
                result["redirect_unfollowed"] = location[:300]
                break
            target_host = host_of(target)
            next_pin = current_pin if target_host == current_pin.hostname else await pin_lookup(target_host)
            if next_pin is None:
                result["redirect_out_of_scope"] = target
                break
            if target == current:
                break
            current, current_pin = target, next_pin
    except httpx.HTTPError as error:
        if not chain:
            result["error"] = f"{type(error).__name__}: {error}"[:300] or type(error).__name__
            return result
        result["redirect_error"] = f"{type(error).__name__}: {error}"[:300]
    assert response is not None
    result.update({
        "reachable": True,
        "status_code": chain[0]["status"],
        "final_url": chain[-1]["url"],
        "final_status": chain[-1]["status"],
        "redirect_chain": chain,
        "redirects_to_https": scheme == "http" and any(c["url"].startswith("https://") for c in chain[1:]),
        "headers": {k.lower(): v for k, v in response.headers.items()},
        "server": response.headers.get("server"),
        "powered_by": response.headers.get("x-powered-by"),
        "title": extract_title(body),
        "body_sample": body,
        "content_type": response.headers.get("content-type"),
    })
    present = {h: response.headers.get(h) for h in SECURITY_HEADERS}
    result["security_headers"] = present
    result["missing_headers"] = [h for h, v in present.items() if not (v or "").strip()]
    result["cookies"] = [parse_cookie(c) for c in response.headers.get_list("set-cookie")]
    acao = response.headers.get("access-control-allow-origin")
    acac = (response.headers.get("access-control-allow-credentials") or "").strip().lower() == "true"
    result["cors"] = {"allow_origin": acao, "allow_credentials": acac,
                      "reflects_origin": acao == PROBE_ORIGIN, "wildcard": acao == "*"}
    return result


async def probe_exposures(client: httpx.AsyncClient, base_url: str, pin: PinnedHost, max_bytes: int) -> dict[str, Any]:
    exposed: dict[str, str] = {}
    info: dict[str, bool] = {}
    for probe in EXPOSURE_PROBES + INFO_PROBES:
        url = urljoin(base_url, probe["path"])
        try:
            response, body, _ = await fetch(client, url, pin, min(max_bytes, 16384))
        except httpx.HTTPError:
            continue
        ok = response.status_code == 200 and bool(probe["validate"](body))
        if probe in INFO_PROBES:
            info[probe["key"]] = ok
        elif ok:
            exposed[probe["key"]] = url
    return {"exposed": exposed, "info": info}


class ScanClient(httpx.AsyncClient):
    """AsyncClient that tolerates hostile ``Location`` headers.

    httpx precomputes ``response.next_request`` even when redirects are not
    followed, and raises ``InvalidURL`` (not an ``HTTPError``) for values such as
    ``javascript:alert(1)``. SurfaceWatch follows redirects itself, so a malformed
    Location must simply not be followed instead of aborting the scan (issue #6).
    """

    def _build_redirect_request(self, request: httpx.Request, response: httpx.Response):  # type: ignore[override]
        try:
            return super()._build_redirect_request(request, response)
        except (httpx.InvalidURL, httpx.RemoteProtocolError, ValueError):
            return None


def make_client(timeout: float, transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
    return ScanClient(
        timeout=httpx.Timeout(timeout),
        verify=False,  # certificate trust is assessed by the TLS collector, not here
        headers={"User-Agent": USER_AGENT},
        follow_redirects=False,
        limits=httpx.Limits(max_connections=10, max_keepalive_connections=0),
        trust_env=False,  # never route through environment proxies
        transport=transport,
    )


async def scan_web(pin: PinnedHost, pin_lookup: PinLookup, *, ports: list[int] | None = None,
                   timeout: float = 5.0, max_bytes: int = 65536, exposures: bool = True,
                   client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    """Probe web services on a pinned host. ``ports`` None means standard 443/80."""
    own = client is None
    client = client or make_client(timeout)
    services: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        if ports:
            targets: list[tuple[str, int | None]] = [(s, p) for p in ports for s in ("https", "http")]
        else:
            targets = [("https", None), ("http", None)]
        identified: set[int] = set()
        for scheme, port in targets:
            effective = port or (443 if scheme == "https" else 80)
            if ports and effective in identified:
                continue  # protocol already identified on this port
            service = await probe_service(client, pin, scheme, port, pin_lookup, max_bytes)
            if service["reachable"]:
                identified.add(effective)
                if exposures:
                    service["exposures"] = await probe_exposures(client, service["url"], pin, max_bytes)
                services.append(service)
            elif service["error"] and not (ports and scheme == "https"):
                errors.append(f"{service['url']}: {service['error']}")
    finally:
        if own:
            await client.aclose()
    return {"host": pin.hostname, "services": services, "errors": errors}
