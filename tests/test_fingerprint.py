"""Technology fingerprinting and outdated-version heuristics."""

from __future__ import annotations

import pytest

from app.collectors.fingerprint import fingerprint, is_outdated, version_tuple


@pytest.mark.parametrize("version,expected", [
    ("2.4.29", (2, 4, 29)), ("1.1.1k", (1, 1, 1)), ("8", (8,)), ("v1.2", ()), ("", ()), ("10.0-beta", (10, 0)),
])
def test_version_tuple(version: str, expected: tuple) -> None:
    assert version_tuple(version) == expected


@pytest.mark.parametrize("name,version,outdated", [
    ("PHP", "5.6.40", True), ("PHP", "8.3.1", False), ("PHP", "8", False),  # "8" may be 8.3
    ("PHP", "7", True), ("nginx", "1.18.0", True), ("nginx", "1.26.2", False),
    ("Apache httpd", "2.4.29", True), ("Apache httpd", "2.4.62", False), ("jQuery", "3.7.1", False),
    ("jQuery", "1.12.4", True), ("Unknown", "0.1", False), ("PHP", None, False), ("PHP", "abc", False),
])
def test_outdated_rules(name: str, version: str | None, outdated: bool) -> None:
    assert is_outdated(name, version)[0] is outdated


def test_fingerprint_from_headers_cookies_and_html() -> None:
    techs = fingerprint({
        "server": "Apache/2.4.29 (Ubuntu) OpenSSL/1.1.1f",
        "powered_by": "PHP/5.6.40",
        "cookies": [{"name": "PHPSESSID"}, {"name": "csrftoken"}],
        "headers": {"via": "1.1 varnish", "x-aspnet-version": "4.0.30319"},
        "body_sample": '<meta name="generator" content="WordPress 5.2.4">'
                       '<script src="/js/jquery-1.12.4.min.js"></script><div id="__next"></div>'
                       '<script src="/_next/static/chunk.js"></script>',
    })
    by_name = {t["name"]: t for t in techs}
    assert by_name["Apache httpd"]["version"] == "2.4.29" and by_name["Apache httpd"]["outdated"]
    assert by_name["OpenSSL"]["version"] == "1.1.1f"
    assert by_name["PHP"]["version"] == "5.6.40"
    assert len(by_name["PHP"]["evidence"]) == 2  # header + cookie
    assert by_name["WordPress"]["version"] == "5.2.4"
    assert by_name["jQuery"]["version"] == "1.12.4"
    assert {"Django", "Varnish", "ASP.NET", "Next.js"} <= set(by_name)


def test_fingerprint_handles_empty_service() -> None:
    assert fingerprint({}) == []
    assert fingerprint({"server": None, "cookies": None, "headers": None, "body_sample": None}) == []


def test_generator_meta_attribute_order() -> None:
    techs = fingerprint({"body_sample": '<meta content="Hugo 0.120.0" name="generator">'})
    assert techs[0]["name"] == "Hugo" and techs[0]["version"] == "0.120.0"


def test_hostile_html_does_not_hang() -> None:
    import time

    body = "<meta name='generator' content='" + "a" * 200_000
    start = time.monotonic()
    fingerprint({"body_sample": body + "jquery" * 10_000})
    assert time.monotonic() - start < 2.0
