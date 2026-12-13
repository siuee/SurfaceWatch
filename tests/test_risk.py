"""Risk engine: findings, confidence labels, scoring and ordering."""

from __future__ import annotations

from app.schemas.scan import Severity
from app.services import risk


def titles(findings) -> set[str]:
    return {f.title for f in findings}


def test_dns_findings_missing_email_security_with_mx_is_medium() -> None:
    findings = risk.dns_findings("example.com", {"records": {"MX": ["10 mx.example.com"], "A": ["1.2.3.4"]},
                                                 "spf": None, "dmarc": None})
    by = {f.title: f for f in findings}
    assert by["No SPF record"].severity == Severity.medium
    assert by["No DMARC policy"].severity == Severity.medium
    assert "No CAA record" in by


def test_dns_findings_without_mx_are_low() -> None:
    findings = risk.dns_findings("example.com", {"records": {"A": ["1.2.3.4"], "CAA": ["0 issue \"x\""]},
                                                 "spf": None, "dmarc": None})
    assert {f.severity for f in findings} == {Severity.low}


def test_spf_variants() -> None:
    base = {"records": {"A": ["1.2.3.4"]}, "dmarc": "v=DMARC1; p=reject"}
    assert "SPF allows any sender (+all)" in titles(risk.dns_findings("e.com", {**base, "spf": "v=spf1 +all"}))
    assert "SPF allows any sender (+all)" in titles(risk.dns_findings("e.com", {**base, "spf": "v=spf1 a all"}))
    assert "SPF policy is neutral (?all)" in titles(risk.dns_findings("e.com", {**base, "spf": "v=spf1 ?all"}))
    assert not {"SPF allows any sender (+all)", "No SPF record"} & titles(
        risk.dns_findings("e.com", {**base, "spf": "v=spf1 include:_spf.google.com -all"}))
    multiple = risk.dns_findings("e.com", {**base, "spf": "v=spf1 -all", "spf_count": 2})
    assert "Multiple SPF records" in titles(multiple)


def test_dmarc_monitor_only() -> None:
    findings = risk.dns_findings("e.com", {"records": {"A": ["1.2.3.4"]}, "spf": "v=spf1 -all",
                                           "dmarc": "v=DMARC1; p = none; rua=mailto:x@e.com"})
    assert "DMARC policy is monitor-only (p=none)" in titles(findings)


def test_dns_errors_produce_no_findings() -> None:
    assert risk.dns_findings("e.com", {"records": {}, "error": "NXDOMAIN"}) == []
    assert risk.dns_findings("e.com", {}) == []


def service(**overrides):
    base = {"url": "https://example.com/", "scheme": "https", "status_code": 200, "missing_headers": [],
            "cookies": [], "cors": {}, "server": None, "powered_by": None, "technologies": [], "exposures": {}}
    base.update(overrides)
    return base


def test_header_findings_are_contextual() -> None:
    findings = risk.http_findings(service(missing_headers=["strict-transport-security", "referrer-policy"]))
    assert {f.confidence for f in findings} == {"contextual"}
    assert {f.severity for f in findings} == {Severity.medium, Severity.info}


def test_hsts_not_reported_for_plain_http() -> None:
    findings = risk.http_findings(service(url="http://example.com/", scheme="http",
                                          missing_headers=["strict-transport-security"]))
    assert "HSTS header missing" not in titles(findings)
    assert "Content served over plain HTTP without redirect to HTTPS" in titles(findings)


def test_http_that_redirects_to_https_is_not_penalised_for_headers() -> None:
    findings = risk.http_findings(service(url="http://example.com/", scheme="http", redirects_to_https=True,
                                          missing_headers=["content-security-policy"]))
    assert findings == []


def test_cookie_flags() -> None:
    findings = risk.http_findings(service(cookies=[
        {"name": "sessionid", "secure": False, "httponly": False, "samesite": None},
        {"name": "prefs", "secure": True, "httponly": False, "samesite": "Lax"},
        {"name": "ok", "secure": True, "httponly": True, "samesite": "Strict"},
    ]))
    by = {f.title: f for f in findings}
    assert by["Cookie 'sessionid' missing Secure, HttpOnly, SameSite"].severity == Severity.medium
    assert by["Cookie 'prefs' missing HttpOnly"].severity == Severity.low
    assert not any("'ok'" in t for t in by)


def test_cors_findings() -> None:
    reflect = risk.http_findings(service(cors={"reflects_origin": True, "allow_credentials": True, "allow_origin": "x"}))
    assert reflect[0].severity == Severity.high
    reflect_nocreds = risk.http_findings(service(cors={"reflects_origin": True, "allow_credentials": False}))
    assert reflect_nocreds[0].severity == Severity.medium
    wildcard = risk.http_findings(service(cors={"wildcard": True, "allow_credentials": True}))
    assert "CORS wildcard with credentials" in titles(wildcard)
    assert risk.http_findings(service(cors={"wildcard": True, "allow_credentials": False})) == []


def test_version_disclosure_requires_digits() -> None:
    assert "Software version disclosed in headers" in titles(risk.http_findings(service(server="nginx/1.18.0")))
    assert risk.http_findings(service(server="nginx")) == []


def test_outdated_software_is_a_hypothesis() -> None:
    findings = risk.http_findings(service(technologies=[{"name": "PHP", "version": "5.6", "outdated": True,
                                                         "outdated_reason": "EOL", "evidence": ["x"]}]))
    assert findings[0].confidence == "hypothesis"


def test_exposure_and_security_txt() -> None:
    findings = risk.http_findings(service(exposures={"exposed": {"env": "https://example.com/.env"},
                                                     "info": {"security_txt": False}}))
    by = {f.title: f for f in findings}
    assert by["Exposed .env file"].severity == Severity.critical
    assert by["No security.txt"].severity == Severity.info


def tls(**cert):
    base = {"expired": False, "days_remaining": 200, "hostname_match": True, "self_signed": False,
            "key_type": "EC", "key_size": 256, "signature_hash": "sha256", "not_after": "2030"}
    base.update(cert)
    return {"reachable": True, "host": "example.com", "port": 443, "protocol": "TLSv1.3", "trusted": True,
            "legacy_tls": False, "certificate": base}


def test_tls_findings() -> None:
    assert risk.tls_findings(tls()) == []
    assert "TLS certificate expired" in titles(risk.tls_findings(tls(expired=True, days_remaining=-3)))
    assert "TLS certificate expires soon" in titles(risk.tls_findings(tls(days_remaining=5)))
    assert "Certificate does not match hostname" in titles(risk.tls_findings(tls(hostname_match=False, sans=["a.com"])))
    assert "Self-signed certificate" in titles(risk.tls_findings(tls(self_signed=True)))
    assert "Weak RSA key" in titles(risk.tls_findings(tls(key_type="RSA", key_size=1024)))
    assert "Weak certificate signature" in titles(risk.tls_findings(tls(signature_hash="sha1")))
    legacy = tls()
    legacy["legacy_tls"] = True
    assert "Legacy TLS protocol supported" in titles(risk.tls_findings(legacy))
    untrusted = tls()
    untrusted["trusted"], untrusted["trust_error"] = False, "unable to get local issuer certificate"
    assert "Certificate chain not trusted" in titles(risk.tls_findings(untrusted))
    assert risk.tls_findings({"reachable": False}) == []


def test_port_findings_only_for_risky_ports() -> None:
    findings = risk.port_findings("example.com", {"open": [
        {"port": 443, "service": "https", "banner": None}, {"port": 6379, "service": "redis", "banner": None},
        {"port": 2375, "service": "docker-api", "banner": None}, {"port": 22, "service": "ssh", "banner": "SSH-2.0"},
    ]})
    assert {f.severity for f in findings} == {Severity.high, Severity.critical}
    assert len(findings) == 2


def test_score_and_grades() -> None:
    make = lambda sev, i: risk._finding(f"k{i}", "a", title=f"t{i}", severity=sev, category="c", evidence="e",
                                        impact="i", remediation="r")
    assert risk.score([]) == (0, "A")
    assert risk.score([make(Severity.info, i) for i in range(50)]) == (0, "A")
    low = risk.score([make(Severity.low, 0)])
    assert low[1] == "A"
    high = risk.score([make(Severity.high, 0)])
    assert high[0] >= 45 and high[1] in {"D", "F"}
    critical = risk.score([make(Severity.critical, 0)])
    assert critical[0] >= 75 and critical[1] == "F"
    many = risk.score([make(Severity.medium, i) for i in range(100)])
    assert many[0] <= 100
    # monotonic: adding a finding never lowers the score
    findings = []
    last = 0
    for i, sev in enumerate([Severity.low, Severity.medium, Severity.high, Severity.low, Severity.critical]):
        findings.append(make(sev, i))
        value, _ = risk.score(findings)
        assert value >= last
        last = value


def test_sort_and_dedupe() -> None:
    a = risk._finding("x", "host", title="A", severity=Severity.low, category="c", evidence="e", impact="i", remediation="r")
    b = risk._finding("y", "host", title="B", severity=Severity.critical, category="c", evidence="e", impact="i", remediation="r")
    ordered = risk.sort_findings([a, b, a])
    assert [f.title for f in ordered] == ["B", "A"]
    assert risk.count_by_severity(ordered) == {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 0}
