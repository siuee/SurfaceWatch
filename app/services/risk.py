"""Risk engine: turns raw observations into evidence-backed findings and a score.

Every finding says what was observed (evidence), why it matters (impact), and how to
fix it (remediation), and carries a confidence label in the spirit of the Day 1
evidence model:

* ``observed``   - directly measured (an exposed .env file returned real content)
* ``contextual`` - a missing control whose importance depends on the application
* ``hypothesis`` - inferred, needs verification (a banner suggests an old version)

Severities are deliberately conservative: a missing header is a hardening
opportunity, not proof of an exploitable vulnerability.
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

from app.schemas.scan import SEVERITY_ORDER, SEVERITY_WEIGHT, ScanFinding as Finding, Severity

OWASP_HEADERS = "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"

HEADER_INFO: dict[str, dict[str, Any]] = {
    "strict-transport-security": {
        "title": "HSTS header missing",
        "severity": Severity.medium,
        "impact": "Without HSTS, browsers may be downgraded to plain HTTP by an on-path attacker (SSL stripping).",
        "remediation": "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on all HTTPS responses.",
        "https_only": True,
    },
    "content-security-policy": {
        "title": "Content-Security-Policy missing",
        "severity": Severity.low,
        "impact": "A CSP limits where scripts can load from, reducing the impact of cross-site scripting (XSS).",
        "remediation": "Define a restrictive Content-Security-Policy (start with default-src 'self') and tighten it over time.",
    },
    "x-content-type-options": {
        "title": "X-Content-Type-Options missing",
        "severity": Severity.low,
        "impact": "Browsers may MIME-sniff responses and execute content as a different type than intended.",
        "remediation": "Send 'X-Content-Type-Options: nosniff'.",
    },
    "x-frame-options": {
        "title": "Clickjacking protection missing",
        "severity": Severity.low,
        "impact": "Pages can be framed by other sites, enabling clickjacking attacks against logged-in users.",
        "remediation": "Send 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' directive.",
    },
    "referrer-policy": {
        "title": "Referrer-Policy missing",
        "severity": Severity.info,
        "impact": "Full URLs (which may contain tokens) can leak to third parties through the Referer header.",
        "remediation": "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
    },
    "permissions-policy": {
        "title": "Permissions-Policy missing",
        "severity": Severity.info,
        "impact": "Powerful browser features (camera, geolocation...) are not explicitly restricted.",
        "remediation": "Send a Permissions-Policy that disables features the site does not use.",
    },
}

RISKY_PORTS: dict[int, tuple[Severity, str]] = {
    21: (Severity.medium, "FTP transmits credentials in clear text."),
    23: (Severity.high, "Telnet transmits credentials and sessions in clear text."),
    135: (Severity.medium, "MS-RPC should never be exposed to the internet."),
    139: (Severity.high, "NetBIOS/SMB exposure enables enumeration and has a long history of wormable bugs."),
    445: (Severity.high, "SMB exposed to the internet is a frequent ransomware entry point."),
    1433: (Severity.high, "Database servers should not be reachable from the internet."),
    1521: (Severity.high, "Database servers should not be reachable from the internet."),
    2375: (Severity.critical, "An unauthenticated Docker API grants full control of the host."),
    3306: (Severity.high, "Database servers should not be reachable from the internet."),
    3389: (Severity.high, "Exposed RDP is heavily brute-forced and a common initial access vector."),
    5432: (Severity.high, "Database servers should not be reachable from the internet."),
    5900: (Severity.high, "VNC is often weakly authenticated and exposes full desktop control."),
    6379: (Severity.high, "Redis is unauthenticated by default and can lead to remote code execution."),
    9200: (Severity.high, "Elasticsearch exposure frequently leads to data leaks."),
    11211: (Severity.high, "Memcached exposure leaks data and enables DDoS amplification."),
    27017: (Severity.high, "MongoDB exposure frequently leads to data leaks."),
}

EXPOSURE_INFO = {
    "git": (Severity.high, "Exposed .git directory", "Source code, history and secrets can be downloaded from the repository metadata.",
            "Block access to /.git in the web server and remove the directory from the web root."),
    "env": (Severity.critical, "Exposed .env file", "Environment files usually contain database passwords, API keys and secrets.",
            "Remove the file from the web root, block dotfiles, and rotate every secret it contained."),
    "server-status": (Severity.medium, "Apache server-status page exposed", "Reveals client IPs, requested URLs and internal virtual hosts.",
                      "Restrict /server-status to localhost or disable mod_status."),
    "ds_store": (Severity.low, ".DS_Store file exposed", "Reveals file and directory names that may not be linked publicly.",
                 "Delete .DS_Store files from the web root and block dotfiles."),
}


def _fid(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:12]


def _finding(key: str, asset: str, **kwargs) -> Finding:
    return Finding(id=_fid(key, asset), asset=asset, **kwargs)


def dns_findings(domain: str, dns: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    if dns.get("error") or not dns.get("records"):
        return findings
    records = dns["records"]
    has_mx = bool(records.get("MX"))
    spf = dns.get("spf")
    if dns.get("spf_count", 0) > 1:
        findings.append(_finding("spf-multiple", domain, title="Multiple SPF records", severity=Severity.medium,
            category="Email security", evidence=f"{dns['spf_count']} TXT records start with v=spf1",
            impact="RFC 7208 makes multiple SPF records a permanent error, so SPF effectively fails.",
            remediation="Merge all mechanisms into a single v=spf1 record.",
            references=["https://www.rfc-editor.org/rfc/rfc7208#section-3.2"]))
    if not spf:
        findings.append(_finding("spf-missing", domain, title="No SPF record", severity=Severity.medium if has_mx else Severity.low,
            category="Email security", evidence="No TXT record starting with v=spf1 was found.",
            impact="Attackers can more easily send email that appears to come from this domain (spoofing / phishing).",
            remediation="Publish an SPF record listing your mail senders, ending in -all (or 'v=spf1 -all' if the domain sends no mail).",
            references=["https://www.cloudflare.com/learning/dns/dns-records/dns-spf-record/"]))
    else:
        lowered = spf.lower()
        if "+all" in lowered or lowered.rstrip().endswith(" all"):
            findings.append(_finding("spf-permissive", domain, title="SPF allows any sender (+all)", severity=Severity.high,
                category="Email security", evidence=f"SPF: {spf}",
                impact="'+all' authorises every server on the internet to send mail as this domain.",
                remediation="Replace +all with -all (hard fail) or ~all (soft fail).", references=[]))
        elif "?all" in lowered:
            findings.append(_finding("spf-neutral", domain, title="SPF policy is neutral (?all)", severity=Severity.low,
                category="Email security", evidence=f"SPF: {spf}",
                impact="A neutral policy gives receivers no guidance, so spoofed mail is rarely rejected.",
                remediation="Use -all once all legitimate senders are listed.", references=[]))
    dmarc = dns.get("dmarc")
    if not dmarc:
        findings.append(_finding("dmarc-missing", domain, title="No DMARC policy", severity=Severity.medium if has_mx else Severity.low,
            category="Email security", evidence=f"No v=DMARC1 TXT record at _dmarc.{domain}.",
            impact="Receivers have no instruction to reject spoofed mail and the owner gets no abuse reports.",
            remediation="Publish 'v=DMARC1; p=none; rua=mailto:...' to monitor, then move to p=quarantine or p=reject.",
            references=["https://dmarc.org/overview/"]))
    elif "p=none" in dmarc.lower().replace(" ", ""):
        findings.append(_finding("dmarc-none", domain, title="DMARC policy is monitor-only (p=none)", severity=Severity.low,
            category="Email security", evidence=f"DMARC: {dmarc}",
            impact="Spoofed messages that fail DMARC are still delivered.",
            remediation="Move to p=quarantine and then p=reject after reviewing aggregate reports.", references=[]))
    if not records.get("CAA") and (records.get("A") or records.get("AAAA")):
        findings.append(_finding("caa-missing", domain, title="No CAA record", severity=Severity.info,
            category="DNS", evidence="No CAA records restrict which CAs may issue certificates.",
            impact="Any public certificate authority may issue certificates for this domain.",
            remediation="Publish CAA records naming the certificate authorities you use (e.g. 0 issue \"letsencrypt.org\").",
            references=["https://www.rfc-editor.org/rfc/rfc8659"]))
    return findings


def http_findings(service: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    asset = service["url"]
    https = service["scheme"] == "https"
    redirected_to_https = service.get("redirects_to_https", False)
    headers_matter = not (not https and redirected_to_https)
    if not https and not redirected_to_https:
        findings.append(_finding("http-cleartext", asset, title="Content served over plain HTTP without redirect to HTTPS",
            severity=Severity.medium, category="Transport security",
            evidence=f"{asset} answered {service.get('status_code')} without redirecting to https://.",
            impact="Traffic (including cookies and credentials) can be read or modified by anyone on the network path.",
            remediation="Serve the site over HTTPS and permanently redirect (301) all HTTP requests to HTTPS.",
            references=["https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure"]))
    if headers_matter:
        for header in service.get("missing_headers", []):
            info = HEADER_INFO[header]
            if info.get("https_only") and not https:
                continue
            findings.append(_finding(f"hdr-{header}", asset, title=info["title"], severity=info["severity"],
                confidence="contextual",
                category="Security headers", evidence=f"Response from {asset} has no '{header}' header.",
                impact=info["impact"], remediation=info["remediation"], references=[OWASP_HEADERS]))
    for cookie in service.get("cookies", []):
        problems = []
        if https and not cookie["secure"]:
            problems.append("Secure")
        if not cookie["httponly"]:
            problems.append("HttpOnly")
        if not cookie["samesite"]:
            problems.append("SameSite")
        if problems:
            sev = Severity.medium if "Secure" in problems or ("HttpOnly" in problems and "sess" in cookie["name"].lower()) else Severity.low
            findings.append(_finding(f"cookie-{cookie['name']}", asset, title=f"Cookie '{cookie['name']}' missing {', '.join(problems)}",
                severity=sev, category="Cookies", evidence=f"Set-Cookie for '{cookie['name']}' lacks: {', '.join(problems)}.",
                impact="Missing cookie flags expose session cookies to theft via XSS (HttpOnly), network sniffing (Secure) or CSRF (SameSite).",
                remediation="Set cookies with Secure; HttpOnly; SameSite=Lax (or Strict).",
                references=["https://owasp.org/www-community/controls/SecureCookieAttribute"]))
    cors = service.get("cors") or {}
    if cors.get("reflects_origin"):
        sev = Severity.high if cors.get("allow_credentials") else Severity.medium
        findings.append(_finding("cors-reflect", asset, title="CORS reflects arbitrary origins" + (" with credentials" if cors.get("allow_credentials") else ""),
            severity=sev, category="CORS",
            evidence=f"Origin {cors.get('allow_origin')} was echoed in Access-Control-Allow-Origin (credentials={cors.get('allow_credentials')}).",
            impact="Any website can read responses from this origin in a victim's browser, potentially including private data.",
            remediation="Validate Origin against an explicit allowlist; never reflect it blindly, especially with credentials.",
            references=["https://portswigger.net/web-security/cors"]))
    elif cors.get("wildcard") and cors.get("allow_credentials"):
        findings.append(_finding("cors-wildcard", asset, title="CORS wildcard with credentials", severity=Severity.medium, category="CORS",
            evidence="Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.",
            impact="Misconfigured CORS intent; browsers block it, but it signals a policy that may be loosened unsafely.",
            remediation="Use an explicit origin allowlist.", references=["https://portswigger.net/web-security/cors"]))
    disclosed = [h for h in ("server", "powered_by") if service.get(h) and any(ch.isdigit() for ch in service.get(h))]
    if disclosed:
        values = "; ".join(f"{h.replace('_', '-')}: {service[h]}" for h in disclosed)
        findings.append(_finding("version-disclosure", asset, title="Software version disclosed in headers", severity=Severity.low,
            category="Information disclosure", evidence=values,
            impact="Exact versions help attackers match known vulnerabilities to the service.",
            remediation="Remove or genericise Server / X-Powered-By headers (e.g. 'ServerTokens Prod', 'expose_php = Off').",
            references=[OWASP_HEADERS]))
    for tech in service.get("technologies", []):
        if tech.get("outdated"):
            findings.append(_finding(f"outdated-{tech['name']}", asset, title=f"Potentially outdated {tech['name']} {tech['version']}",
                severity=Severity.medium, category="Outdated software", confidence="hypothesis",
                evidence=f"{tech['name']} {tech['version']} detected ({'; '.join(tech['evidence'])}).",
                impact=tech.get("outdated_reason") or "Older releases may lack security fixes.",
                remediation=f"Upgrade {tech['name']} to a supported release. Verify the version on the host; banners can be inaccurate or backported.",
                references=["https://endoflife.date/"]))
    for key, url in (service.get("exposures") or {}).get("exposed", {}).items():
        sev, title, impact, fix = EXPOSURE_INFO[key]
        findings.append(_finding(f"exposure-{key}", url, title=title, severity=sev, category="Sensitive file exposure",
            evidence=f"{url} returned 200 with content matching a real {key} file.", impact=impact, remediation=fix,
            references=["https://owasp.org/www-project-web-security-testing-guide/"]))
    info = (service.get("exposures") or {}).get("info", {})
    if https and info and not info.get("security_txt"):
        findings.append(_finding("security-txt", asset, title="No security.txt", severity=Severity.info, category="Disclosure policy",
            evidence=f"{asset}.well-known/security.txt was not found.",
            impact="Security researchers have no published way to report vulnerabilities.",
            remediation="Publish /.well-known/security.txt with a Contact field (RFC 9116).",
            references=["https://securitytxt.org/"]))
    if service.get("redirect_out_of_scope"):
        findings.append(_finding("redirect-oos", asset, title="Redirects outside the authorized scope", severity=Severity.info,
            category="Scope", evidence=f"Redirect to {service['redirect_out_of_scope']} was not followed.",
            impact="The destination is not authorized for assessment, so it was not inspected.",
            remediation="Add the destination to ALLOWED_DOMAINS only if you are authorized to assess it.", references=[]))
    return findings


def tls_findings(tls: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    if not tls.get("reachable"):
        return findings
    asset = f"{tls['host']}:{tls['port']}"
    cert = tls.get("certificate") or {}
    if cert.get("expired"):
        findings.append(_finding("tls-expired", asset, title="TLS certificate expired", severity=Severity.high, category="TLS",
            evidence=f"Certificate expired on {cert['not_after']}.",
            impact="Browsers show blocking warnings; users trained to click through become vulnerable to interception.",
            remediation="Renew the certificate and automate renewal (e.g. ACME / Let's Encrypt).", references=[]))
    elif cert and cert.get("days_remaining", 999) < 14:
        findings.append(_finding("tls-expiring", asset, title="TLS certificate expires soon", severity=Severity.medium, category="TLS",
            evidence=f"Certificate expires in {cert['days_remaining']} day(s) on {cert['not_after']}.",
            impact="An expired certificate will break access and erode user trust.",
            remediation="Renew now and automate renewal.", references=[]))
    if cert and not cert.get("hostname_match", True):
        findings.append(_finding("tls-hostname", asset, title="Certificate does not match hostname", severity=Severity.high, category="TLS",
            evidence=f"{tls['host']} is not covered by CN/SAN: {', '.join(cert.get('sans') or [cert.get('subject_cn') or '?'])}.",
            impact="Clients cannot verify they are talking to the right server.",
            remediation="Issue a certificate whose SAN list includes this hostname.", references=[]))
    if cert.get("self_signed"):
        findings.append(_finding("tls-selfsigned", asset, title="Self-signed certificate", severity=Severity.medium, category="TLS",
            evidence=f"Issuer equals subject ({cert.get('issuer_cn')}).",
            impact="Clients cannot validate the server identity; man-in-the-middle attacks become hard to detect.",
            remediation="Use a certificate from a trusted public CA.", references=[]))
    elif tls.get("trusted") is False and not cert.get("expired") and cert.get("hostname_match", True):
        findings.append(_finding("tls-untrusted", asset, title="Certificate chain not trusted", severity=Severity.medium, category="TLS",
            evidence=f"Verification failed: {tls.get('trust_error')}.",
            impact="Clients will warn or refuse to connect.", remediation="Serve the full chain from a trusted CA.", references=[]))
    if tls.get("protocol") in {"TLSv1", "TLSv1.1", "SSLv3"} or tls.get("legacy_tls") is True:
        findings.append(_finding("tls-legacy", asset, title="Legacy TLS protocol supported", severity=Severity.medium, category="TLS",
            evidence=f"Negotiated {tls.get('protocol')}; legacy TLS 1.0/1.1 accepted: {tls.get('legacy_tls')}.",
            impact="TLS 1.0/1.1 are deprecated (RFC 8996) and lack modern protections.",
            remediation="Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.", references=["https://www.rfc-editor.org/rfc/rfc8996"]))
    if cert.get("key_type") == "RSA" and (cert.get("key_size") or 4096) < 2048:
        findings.append(_finding("tls-weakkey", asset, title="Weak RSA key", severity=Severity.high, category="TLS",
            evidence=f"RSA {cert.get('key_size')}-bit key.", impact="Keys under 2048 bits can be factored by well-resourced attackers.",
            remediation="Re-issue the certificate with an RSA 2048+ or ECDSA P-256 key.", references=[]))
    if cert.get("signature_hash") in {"md5", "sha1"}:
        findings.append(_finding("tls-weaksig", asset, title="Weak certificate signature", severity=Severity.medium, category="TLS",
            evidence=f"Signed with {cert['signature_hash']}.", impact="SHA-1/MD5 signatures are vulnerable to collision attacks.",
            remediation="Re-issue with SHA-256 or better.", references=[]))
    return findings


def port_findings(host: str, ports: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for entry in ports.get("open", []):
        port = entry["port"]
        if port in RISKY_PORTS:
            sev, why = RISKY_PORTS[port]
            findings.append(_finding(f"port-{port}", f"{host}:{port}", title=f"{entry['service'].upper()} port {port} exposed",
                severity=sev, category="Exposed services",
                evidence=f"TCP {port} accepted a connection" + (f"; banner: {entry['banner']}" if entry.get("banner") else "."),
                impact=why, remediation="Restrict the service with a firewall / security group, or place it behind a VPN.",
                references=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]))
    return findings


def score(findings: list[Finding]) -> tuple[int, str]:
    """Risk score 0 (no observed risk) to 100 (severe), plus a letter grade."""
    raw = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    value = round(100 * (1 - math.exp(-raw / 60)))
    if any(f.severity == Severity.critical for f in findings):
        value = max(value, 75)
    elif any(f.severity == Severity.high for f in findings):
        value = max(value, 45)
    for limit, grade in ((10, "A"), (25, "B"), (45, "C"), (65, "D")):
        if value < limit:
            return value, grade
    return value, "F"


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def sort_findings(findings: list[Finding]) -> list[Finding]:
    unique: dict[str, Finding] = {}
    for f in findings:
        unique.setdefault(f.id, f)
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    return sorted(unique.values(), key=lambda f: (order[f.severity], f.category, f.asset))
