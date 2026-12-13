"""Technology fingerprinting from HTTP headers, cookies and HTML.

Versions come from banners, which can be wrong, hidden or backported, so an old
version is reported as *potentially* outdated, never as a confirmed vulnerability.
"""

from __future__ import annotations

import re
from typing import Any

# (name, category, source, regex). A capture group, when present, is the version.
RULES: list[tuple[str, str, str, str]] = [
    ("nginx", "Web server", "server", r"nginx(?:/([\d.]+))?"),
    ("Apache httpd", "Web server", "server", r"apache(?:/([\d.]+))?"),
    ("Microsoft IIS", "Web server", "server", r"microsoft-iis(?:/([\d.]+))?"),
    ("LiteSpeed", "Web server", "server", r"litespeed"),
    ("Caddy", "Web server", "server", r"caddy"),
    ("Cloudflare", "CDN / WAF", "server", r"cloudflare"),
    ("Werkzeug", "Web server", "server", r"werkzeug(?:/([\d.]+))?"),
    ("uvicorn", "Web server", "server", r"uvicorn"),
    ("gunicorn", "Web server", "server", r"gunicorn(?:/([\d.]+))?"),
    ("OpenSSL", "Library", "server", r"openssl/([\d.]+[a-z]?)"),
    ("PHP", "Language", "powered_by", r"php(?:/([\d.]+))?"),
    ("PHP", "Language", "server", r"php/([\d.]+)"),
    ("ASP.NET", "Framework", "powered_by", r"asp\.net"),
    ("Express", "Framework", "powered_by", r"express"),
    ("Next.js", "Framework", "powered_by", r"next\.js(?: ([\d.]+))?"),
    ("ASP.NET", "Framework", "header:x-aspnet-version", r"([\d.]+)"),
    ("Varnish", "Cache", "header:via", r"varnish"),
    ("Amazon CloudFront", "CDN / WAF", "header:via", r"cloudfront"),
    ("Fastly", "CDN / WAF", "header:x-served-by", r"cache-"),
    ("Amazon S3", "Hosting", "server", r"amazons3"),
    ("Vercel", "Hosting", "server", r"vercel"),
    ("GitHub Pages", "Hosting", "server", r"github\.com"),
    ("PHP", "Language", "cookie", r"^phpsessid$"),
    ("Java Servlet", "Framework", "cookie", r"^jsessionid$"),
    ("ASP.NET", "Framework", "cookie", r"^asp\.net_sessionid$"),
    ("Laravel", "Framework", "cookie", r"^laravel_session$"),
    ("Django", "Framework", "cookie", r"^csrftoken$"),
    ("WordPress", "CMS", "html", r"/wp-(?:content|includes)/"),
    ("WordPress", "CMS", "generator", r"wordpress\s*([\d.]+)?"),
    ("Drupal", "CMS", "generator", r"drupal\s*([\d.]+)?"),
    ("Joomla", "CMS", "generator", r"joomla!?\s*([\d.]+)?"),
    ("Ghost", "CMS", "generator", r"ghost\s*([\d.]+)?"),
    ("Hugo", "Static site", "generator", r"hugo\s*([\d.]+)?"),
    ("Next.js", "Framework", "html", r"/_next/static/"),
    ("Nuxt", "Framework", "html", r"/_nuxt/"),
    ("React", "JS library", "html", r"data-reactroot|react(?:\.production)?(?:\.min)?\.js"),
    ("Vue.js", "JS library", "html", r"vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js"),
    ("Angular", "JS library", "html", r"ng-version=\"([\d.]+)\""),
    ("jQuery", "JS library", "html", r"jquery[.-]?([\d]+\.[\d]+\.[\d]+)?(?:\.min)?\.js"),
    ("Bootstrap", "UI framework", "html", r"bootstrap(?:@|[.-])?([\d]+\.[\d]+\.[\d]+)?(?:\.min)?\.(?:css|js)"),
    ("Google Analytics", "Analytics", "html", r"googletagmanager\.com|google-analytics\.com"),
]

GENERATOR_RE = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)
GENERATOR_RE2 = re.compile(r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']generator", re.I)

# Minimum versions considered currently supported (conservative, for learning purposes).
MIN_SUPPORTED: dict[str, tuple[str, str]] = {
    "PHP": ("8.1", "PHP versions before 8.1 no longer receive security fixes."),
    "Apache httpd": ("2.4.58", "Apache httpd releases before 2.4.58 have published CVEs fixed in later 2.4.x releases."),
    "nginx": ("1.24", "nginx branches before 1.24 are no longer maintained."),
    "Microsoft IIS": ("10.0", "IIS before 10.0 ships with Windows versions that are end-of-life."),
    "jQuery": ("3.5.0", "jQuery before 3.5.0 is affected by XSS issues (CVE-2020-11022/11023)."),
    "Bootstrap": ("4.3.1", "Bootstrap before 4.3.1 / 3.4.1 is affected by XSS issues (CVE-2019-8331)."),
    "WordPress": ("6.4", "Older WordPress cores miss security releases; keep core updated."),
    "OpenSSL": ("3.0", "OpenSSL 1.x is end-of-life."),
    "Drupal": ("10.0", "Drupal 7/9 are end-of-life."),
}


def version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for piece in re.split(r"[.\-]", version):
        digits = re.match(r"\d+", piece)
        if not digits:
            break
        parts.append(int(digits.group()))
    return tuple(parts)


def is_outdated(name: str, version: str | None) -> tuple[bool, str | None]:
    if not version or name not in MIN_SUPPORTED:
        return False, None
    minimum, reason = MIN_SUPPORTED[name]
    current = version_tuple(version)
    if not current:
        return False, None
    floor = version_tuple(minimum)
    # "PHP/8" must not be called older than "8.1": compare only the observed precision.
    if len(current) < len(floor):
        floor = floor[: len(current)]
    return current < floor, reason


def fingerprint(service: dict[str, Any]) -> list[dict[str, Any]]:
    headers = service.get("headers") or {}
    body = service.get("body_sample") or ""
    sources: dict[str, list[str]] = {
        "server": [service.get("server") or ""],
        "powered_by": [service.get("powered_by") or ""],
        "cookie": [c.get("name", "") for c in service.get("cookies") or []],
        "html": [body],
        "generator": GENERATOR_RE.findall(body) + GENERATOR_RE2.findall(body),
    }
    found: dict[str, dict[str, Any]] = {}
    for name, category, source, pattern in RULES:
        values = sources.get(source)
        if values is None and source.startswith("header:"):
            values = [headers.get(source.split(":", 1)[1], "")]
        for value in values or []:
            if not value:
                continue
            match = re.search(pattern, value, re.I)
            if not match:
                continue
            version = match.group(1) if match.groups() and match.group(1) else None
            entry = found.setdefault(name, {"name": name, "category": category, "version": None, "evidence": []})
            if version and not entry["version"]:
                entry["version"] = version
            evidence = f"{source}: {match.group(0)[:80]}"
            if evidence not in entry["evidence"]:
                entry["evidence"].append(evidence)
    techs = list(found.values())
    for tech in techs:
        outdated, reason = is_outdated(tech["name"], tech["version"])
        tech["outdated"] = outdated
        tech["outdated_reason"] = reason if outdated else None
    return sorted(techs, key=lambda t: (t["category"], t["name"]))
