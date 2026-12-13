"""Report rendering (escaping of hostile content) and the command line interface."""

from __future__ import annotations

import json

import pytest

from app import cli
from app.core import config as config_module
from app.lab import Lab
from app.schemas.scan import ScanFinding, ScanResult, Severity
from app.services import reports

HOSTILE = '<img src=x onerror=alert(1)>|`*_[x](javascript:alert(1))'


def hostile_result() -> ScanResult:
    finding = ScanFinding(id="f1", title=HOSTILE, severity=Severity.high, category="Test", asset=HOSTILE,
                          evidence=HOSTILE, impact="i", remediation="r", references=["https://x.test/"])
    return ScanResult(id="abc", target="example.com", status="completed", started_at="2026-01-01T00:00:00+00:00",
                      risk_score=50, grade="D", counts={"high": 1}, asset_count=1, findings=[finding],
                      assets=[{"host": "example.com", "addresses": ["93.184.216.34"], "technologies": [],
                               "services": [{"url": "https://example.com/", "status_code": 200, "title": HOSTILE}]}],
                      inventory=[{"name": "www.example.com", "status": "live", "authorized": True, "sources": ["x"]}],
                      notes=[HOSTILE])


def test_html_report_escapes_target_content() -> None:
    html = reports.to_html(hostile_result())
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "Content-Security-Policy" in html


def test_markdown_report_escapes_target_content() -> None:
    md = reports.to_markdown(hostile_result())
    import re

    assert not re.search(r"(?<!\\)<img", md) and "\\<img" in md  # every "<" is escaped
    assert not re.search(r"(?<!\\)\]\(javascript:", md)  # link syntax is neutralised
    assert "## Discovered subdomain inventory" in md and "## Scan notes" in md


def test_json_report_round_trips() -> None:
    data = json.loads(reports.to_json(hostile_result()))
    assert ScanResult.model_validate(data).findings[0].title == HOSTILE


def test_empty_report() -> None:
    empty = ScanResult(id="e", target="example.com", status="completed", started_at="t", risk_score=0, grade="A")
    assert "No findings" in reports.to_markdown(empty)
    assert "No findings" in reports.to_html(empty)


@pytest.fixture()
def cli_env(monkeypatch: pytest.MonkeyPatch, tmp_path):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    monkeypatch.setenv("AUTHORIZED_DOMAINS", "example.com")
    monkeypatch.setenv("ENABLE_LIVE_HTTP", "false")
    monkeypatch.setenv("ENABLE_CT_LOGS", "false")
    monkeypatch.setenv("COLUMNS", "160")
    from app.database.session import reset_engine_cache
    config_module.reset_settings_cache()
    reset_engine_cache()
    yield tmp_path
    config_module.reset_settings_cache()
    reset_engine_cache()


def test_parser_validation() -> None:
    parser = cli.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["scan", "example.com", "--port-list", "abc"])
    with pytest.raises(SystemExit):
        parser.parse_args(["scan", "example.com", "--http-ports", "70000"])
    with pytest.raises(SystemExit):
        parser.parse_args([])
    assert parser.parse_args(["scan", "example.com", "--port-list", "22,443"]).port_list == [22, 443]


def test_scan_requires_confirmation_when_not_interactive(cli_env, monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["scan", "example.com"]) == 1


@pytest.mark.parametrize("domain", ["google.com", "localhost", "http://example.com", "10.0.0.1"])
def test_scan_refuses_out_of_scope(cli_env, domain: str) -> None:
    assert cli.main(["scan", domain, "--yes", "--no-save"]) == 1


def test_lab_scan_via_cli_writes_reports_and_history(cli_env, monkeypatch, capsys) -> None:
    lab = Lab(http_port=0, https_port=0).start()
    try:
        monkeypatch.setenv("ENABLE_LAB_TARGET", "true")
        monkeypatch.setenv("LAB_HTTP_PORT", str(lab.http_port))
        monkeypatch.setenv("LAB_HTTPS_PORT", str(lab.https_port))
        config_module.reset_settings_cache()
        out = cli_env / "report.json"
        code = cli.main(["scan", "localhost", "--yes", "--format", "json", "-o", str(out), "--fail-on", "high"])
        assert code == 2  # the lab has high/critical findings
        data = json.loads(out.read_text())
        assert data["grade"] == "F" and data["target"] == "localhost"

        assert cli.main(["scan", "localhost", "--yes", "--format", "md", "--no-save"]) == 0
        assert "# SurfaceWatch report: localhost" in capsys.readouterr().out

        assert cli.main(["history"]) == 0
        assert cli.main(["show", data["id"][:8], "--format", "html", "-o", str(cli_env / "r.html")]) == 0
        assert "<!DOCTYPE html>" in (cli_env / "r.html").read_text()
        assert cli.main(["show", "deadbeef"]) == 1
    finally:
        lab.stop()


def test_passive_scan_without_live_checks(cli_env, monkeypatch) -> None:
    from app.services import scan_engine

    monkeypatch.setattr(scan_engine.dns_intel, "collect_dns", lambda host, settings: {
        "domain": host, "records": {"A": ["93.184.216.34"]}, "spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject",
        "error": None, "evidence": []})
    assert cli.main(["scan", "example.com", "--yes", "--no-subdomains", "--fail-on", "low"]) == 0


def test_store_marks_interrupted_scans(cli_env) -> None:
    store = cli._store()
    store.create("11111111-1111-1111-1111-111111111111", "example.com", {}, False)
    store.set_status("11111111-1111-1111-1111-111111111111", "running")
    assert store.mark_interrupted() == 1
    scan = store.get("11111111-1111-1111-1111-111111111111")
    assert scan.status == "failed" and "Interrupted" in scan.error
    assert store.mark_interrupted() == 0
    assert store.delete("11111111-1111-1111-1111-111111111111") is True
    assert store.delete("11111111-1111-1111-1111-111111111111") is False
