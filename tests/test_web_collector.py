"""Pinned web collector: headers, cookies, CORS, redirects, exposures, limits."""

from __future__ import annotations

import httpx
import pytest

from app.collectors import web
from app.core.pinning import PinnedHost

PIN = PinnedHost("example.com", ("93.184.216.34",))
OTHER_PIN = PinnedHost("www.example.com", ("93.184.216.35",))


def client_for(handler) -> httpx.AsyncClient:
    return web.make_client(2.0, transport=httpx.MockTransport(handler))


async def lookup_www_only(host: str):
    return OTHER_PIN if host == "www.example.com" else None


def route(routes: dict, default=(404, {}, "not found")):
    """Build a handler keyed by (sni_hostname, scheme, path)."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        key = (request.extensions.get("sni_hostname"), request.url.scheme, request.url.path)
        status, headers, body = routes.get(key, default)
        if isinstance(status, Exception):
            raise status
        return httpx.Response(status, headers=headers, text=body, request=request)

    handler.seen = seen  # type: ignore[attr-defined]
    return handler


def test_parse_cookie_attributes() -> None:
    cookie = web.parse_cookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert cookie == {"name": "sid", "secure": True, "httponly": True, "samesite": "Lax"}
    bare = web.parse_cookie("theme=dark")
    assert bare == {"name": "theme", "secure": False, "httponly": False, "samesite": None}
    assert web.parse_cookie("x=1; SameSite=")["samesite"] is None
    assert web.parse_cookie("")["name"] == ""


@pytest.mark.parametrize("body,title", [
    ("<html><title> Hello \n World </title></html>", "Hello World"),
    ("<TITLE>Caps</TITLE>", "Caps"),
    ("<html>no title</html>", None),
    ("<title></title>", None),
    ("<title>" + "x" * 500 + "</title>", "x" * 200),
])
def test_extract_title(body: str, title: str | None) -> None:
    assert web.extract_title(body) == title


async def test_https_service_headers_cookies_and_cors() -> None:
    handler = route({
        ("example.com", "https", "/"): (200, [
            ("server", "nginx/1.18.0"), ("x-frame-options", "DENY"), ("content-security-policy", "  "),
            ("set-cookie", "sid=1; Secure; HttpOnly"), ("set-cookie", "pref=1"),
            ("access-control-allow-origin", web.PROBE_ORIGIN), ("access-control-allow-credentials", "true"),
        ], "<title>Home</title>"),
    })
    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client, exposures=False)
    services = result["services"]
    assert [s["scheme"] for s in services] == ["https", "http"]
    svc = services[0]  # https is probed first
    assert svc["title"] == "Home" and svc["server"] == "nginx/1.18.0"
    assert "x-frame-options" not in svc["missing_headers"]
    assert "content-security-policy" in svc["missing_headers"]  # whitespace-only counts as missing
    assert [c["name"] for c in svc["cookies"]] == ["sid", "pref"]
    assert svc["cors"]["reflects_origin"] and svc["cors"]["allow_credentials"]
    # every request was pinned
    assert all(r.url.host == "93.184.216.34" for r in handler.seen)
    assert all(r.headers["origin"] == web.PROBE_ORIGIN for r in handler.seen)


async def test_http_redirect_to_https_is_detected_and_followed_on_same_host() -> None:
    handler = route({
        ("example.com", "http", "/"): (301, {"location": "https://example.com/"}, ""),
        ("example.com", "https", "/"): (200, {}, "ok"),
    })
    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client, exposures=False)
    http = next(s for s in result["services"] if s["scheme"] == "http")
    assert http["redirects_to_https"] is True
    assert [c["status"] for c in http["redirect_chain"]] == [301, 200]


async def test_redirect_to_authorized_host_is_repinned() -> None:
    handler = route({
        ("example.com", "https", "/"): (302, {"location": "https://www.example.com/login"}, ""),
        ("www.example.com", "https", "/login"): (200, {}, "<title>Login</title>"),
    })
    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client, exposures=False)
    svc = result["services"][0]
    assert svc["final_url"] == "https://www.example.com/login"
    hop = [r for r in handler.seen if r.url.path == "/login"][0]
    assert hop.url.host == "93.184.216.35"  # connected to www's own validated IP


@pytest.mark.parametrize("location", [
    "https://evil.test/steal", "//evil.test/x", "https://example.com.evil.test/", "javascript:alert(1)",
    "file:///etc/passwd", "http://[::1", "https://", "http://user@127.0.0.1/",
])
async def test_redirects_outside_scope_are_not_followed(location: str) -> None:
    handler = route({("example.com", "https", "/"): (302, {"location": location}, "")})
    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client, exposures=False)
    svc = result["services"][0]
    assert len(svc["redirect_chain"]) == 1
    assert all(r.extensions["sni_hostname"] == "example.com" for r in handler.seen)


async def test_redirect_loop_is_bounded() -> None:
    handler = route({
        ("example.com", "https", "/"): (302, {"location": "/a"}, ""),
        ("example.com", "https", "/a"): (302, {"location": "/"}, ""),
    })
    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client, exposures=False)
    assert len(result["services"][0]["redirect_chain"]) == web.MAX_REDIRECTS + 1


async def test_self_redirect_stops_immediately() -> None:
    handler = route({("example.com", "https", "/"): (302, {"location": "https://example.com/"}, "")})
    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client, exposures=False)
    assert len(result["services"][0]["redirect_chain"]) == 1


async def test_connection_errors_are_reported_not_raised() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client)
    assert result["services"] == []
    assert len(result["errors"]) == 2 and "ConnectError" in result["errors"][0]


async def test_timeout_mid_redirect_keeps_first_response() -> None:
    handler = route({
        ("example.com", "https", "/"): (302, {"location": "/next"}, ""),
        ("example.com", "https", "/next"): (httpx.ReadTimeout("slow"), {}, ""),
    })
    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client, exposures=False)
    svc = result["services"][0]
    assert svc["status_code"] == 302 and "ReadTimeout" in svc["redirect_error"]


async def test_body_is_read_up_to_limit_only() -> None:
    produced = {"n": 0}

    async def body():
        for _ in range(1000):
            produced["n"] += 1
            yield b"x" * 1024

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body(), request=request)

    async with client_for(handler) as client:
        response, text, size = await web.fetch(client, "https://example.com/", PIN, 2048)
    assert size == 2048 and len(text) == 2048
    assert produced["n"] <= 3


async def test_exposures_detected_only_with_real_content() -> None:
    handler = route({
        ("example.com", "https", "/"): (200, {}, "home"),
        ("example.com", "https", "/.git/HEAD"): (200, {}, "ref: refs/heads/main\n"),
        ("example.com", "https", "/.env"): (200, {}, "<html><body>Page not found</body></html>"),  # soft 404
        ("example.com", "https", "/server-status"): (403, {}, "Forbidden"),
        ("example.com", "https", "/robots.txt"): (200, {}, "User-agent: *\nDisallow: /admin"),
        ("example.com", "https", "/.well-known/security.txt"): (200, {}, "<html>home page</html>"),
    })
    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, client=client)
    exposures = result["services"][0]["exposures"]
    assert exposures["exposed"] == {"git": "https://example.com/.git/HEAD"}
    assert exposures["info"] == {"robots": True, "security_txt": False}


async def test_custom_ports_identify_protocol_once_per_port() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.port == 8443 and request.url.scheme == "https":
            return httpx.Response(200, text="tls", request=request)
        if request.url.port == 8080 and request.url.scheme == "http":
            return httpx.Response(200, text="plain", request=request)
        raise httpx.ConnectError("wrong protocol", request=request)

    async with client_for(handler) as client:
        result = await web.scan_web(PIN, lookup_www_only, ports=[8080, 8443], client=client, exposures=False)
    assert sorted((s["scheme"], s["port"]) for s in result["services"]) == [("http", 8080), ("https", 8443)]
    assert {s["url"] for s in result["services"]} == {"http://example.com:8080/", "https://example.com:8443/"}
    assert result["errors"] == []  # https attempts on plain ports are expected, not errors
