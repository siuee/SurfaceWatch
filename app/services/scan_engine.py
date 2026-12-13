"""Scan orchestration: authorize -> DNS -> subdomains -> pinned live checks -> risk.

The engine is pure orchestration; every collector is injectable so the whole flow
can be tested without touching the network.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from app.collectors import dns_intel, fingerprint, ports, subdomains, tls, web
from app.collectors.http_security import HttpSecurityCollector
from app.core.config import Settings
from app.core.destination_safety import DestinationSafetyError
from app.core.pinning import PinnedHost, lab_pin, pin_host, system_resolver
from app.schemas.evidence import EvidenceRecord
from app.schemas.scan import ScanFinding, ScanOptions, ScanResult, Severity
from app.services import risk
from app.services.scope import ScanTarget, is_authorized_host

EventSink = Callable[[dict[str, Any]], Awaitable[None]]


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


async def _noop(_event: dict[str, Any]) -> None:
    return None


@dataclass
class ScanOutput:
    result: ScanResult
    evidence: list[EvidenceRecord] = field(default_factory=list)


class ScanEngine:
    """Runs a complete assessment of one authorized target."""

    def __init__(self, settings: Settings, *, dns_fn=None, resolve_fn=None, subdomain_fn=None,
                 web_fn=None, tls_fn=None, ports_fn=None, pin_resolver=None) -> None:
        self.settings = settings
        self.dns_fn = dns_fn or (lambda host: dns_intel.collect_dns(host, settings))
        self.resolve_fn = resolve_fn or dns_intel.resolve_addresses
        self.subdomain_fn = subdomain_fn or subdomains.discover_subdomains
        self.web_fn = web_fn or web.scan_web
        self.tls_fn = tls_fn or tls.scan_tls
        self.ports_fn = ports_fn or ports.scan_ports
        self.pin_resolver = pin_resolver or system_resolver

    async def run(self, target: ScanTarget, options: ScanOptions, emit: EventSink = _noop,
                  scan_id: str | None = None) -> ScanOutput:
        scan_id = scan_id or str(uuid.uuid4())
        domain = target.hostname
        started = now_iso()
        clock = time.monotonic()
        events: list[dict[str, Any]] = []
        findings: list[ScanFinding] = []
        notes: list[str] = []
        evidence: list[EvidenceRecord] = []

        async def send(event: dict[str, Any]) -> None:
            event = {"t": round(time.monotonic() - clock, 2), **event}
            events.append(event)
            try:
                await emit(event)
            except Exception:  # a broken listener must never break the scan
                pass

        async def add(new: list[ScanFinding]) -> None:
            for f in new:
                findings.append(f)
                await send({"type": "finding", "severity": f.severity.value, "title": f.title, "asset": f.asset})

        live = self.settings.enable_live_http or target.lab
        if target.lab and not options.http_ports:
            options = options.model_copy(update={"http_ports": [self.settings.lab_http_port, self.settings.lab_https_port]})
        await send({"type": "phase", "phase": "scope", "status": "done",
                    "message": f"{domain} authorized (scope: {target.matched_scope})" + (" [local lab]" if target.lab else "")})

        # ---- 1. DNS intelligence -------------------------------------------------
        await send({"type": "phase", "phase": "dns", "status": "start", "message": "Enumerating DNS records"})
        if target.lab:
            dns: dict[str, Any] = {"domain": domain, "records": {"A": ["127.0.0.1"]}, "spf": None, "dmarc": None,
                                   "error": None, "lab": True}
        else:
            dns = await asyncio.to_thread(self.dns_fn, domain)
            evidence.extend(dns.pop("evidence", []) or [])
            await add(risk.dns_findings(domain, dns))
        total = sum(len(v) for v in dns.get("records", {}).values())
        await send({"type": "phase", "phase": "dns", "status": "done",
                    "message": dns.get("error") or f"{total} DNS records collected"})

        # ---- 2. Subdomain discovery (inventory only) -----------------------------
        hosts: list[dict[str, Any]] = [{"host": domain, "type": "root", "sources": ["input"], "addresses": []}]
        inventory: list[dict[str, Any]] = []
        sub_meta: dict[str, Any] = {}
        if options.subdomains and not target.lab and options.max_subdomains > 0 and not dns.get("error"):
            await send({"type": "phase", "phase": "subdomains", "status": "start",
                        "message": "Searching certificate transparency logs and common names"})
            limit = min(options.max_subdomains, self.settings.max_subdomains or options.max_subdomains)
            sub_meta = await self.subdomain_fn(domain, self.resolve_fn, use_ct=self.settings.enable_ct_logs, limit=limit)
            for entry in sub_meta.get("live", []):
                authorized = is_authorized_host(entry["name"], self.settings)
                item = {**entry, "authorized": authorized, "status": "live"}
                inventory.append(item)
                await send({"type": "asset", "host": entry["name"], "addresses": entry["addresses"],
                            "sources": entry["sources"], "authorized": authorized})
                if authorized:
                    hosts.append({"host": entry["name"], "type": "subdomain", "sources": entry["sources"],
                                  "addresses": entry["addresses"]})
            for entry in sub_meta.get("historical", []):
                inventory.append({**entry, "authorized": is_authorized_host(entry["name"], self.settings),
                                  "status": "historical"})
            for note in sub_meta.get("notes", []):
                notes.append(note)
                await send({"type": "log", "level": "warn", "message": note})
            skipped = sum(1 for i in inventory if i["status"] == "live" and not i["authorized"])
            if skipped:
                notes.append(f"{skipped} discovered subdomain(s) are not authorized and were inventoried but not scanned. "
                             "Enable ALLOW_SUBDOMAINS or list them in AUTHORIZED_DOMAINS to assess them.")
            await send({"type": "phase", "phase": "subdomains", "status": "done",
                        "message": f"{len(sub_meta.get('live', []))} live subdomains ({len(hosts) - 1} authorized), "
                                   f"{len(sub_meta.get('historical', []))} historical"})
        else:
            await send({"type": "phase", "phase": "subdomains", "status": "skipped", "message": "Subdomain discovery skipped"})

        # ---- 3. Live checks over pinned connections ------------------------------
        assets: list[dict[str, Any]] = []
        if not live:
            notes.append("Live network checks are disabled (ENABLE_LIVE_HTTP=false); only passive DNS intelligence ran.")
            await send({"type": "phase", "phase": "services", "status": "skipped",
                        "message": "Live checks disabled (ENABLE_LIVE_HTTP=false)"})
            assets = [{**h, "services": [], "technologies": [], "tls": [], "ports": None, "status": "not-assessed"} for h in hosts]
        else:
            await send({"type": "phase", "phase": "services", "status": "start",
                        "message": f"Assessing web, TLS{' and ports' if options.ports else ''} on {len(hosts)} host(s)"})
            pins: dict[str, PinnedHost | None] = {}
            pin_lock = asyncio.Lock()

            async def pin_lookup(hostname: str) -> PinnedHost | None:
                async with pin_lock:
                    if hostname in pins:
                        return pins[hostname]
                    if target.lab and hostname == domain:
                        pins[hostname] = lab_pin(hostname)
                    elif not is_authorized_host(hostname, self.settings):
                        pins[hostname] = None
                    else:
                        try:
                            pins[hostname] = await asyncio.to_thread(pin_host, hostname, resolver=self.pin_resolver)
                        except DestinationSafetyError as exc:
                            pins[hostname] = None
                            notes.append(str(exc))
                            if "blocked address" in str(exc):
                                await add([risk._finding("internal-ip", hostname, title="DNS points to a non-public address",
                                    severity=Severity.low, category="DNS", confidence="observed",
                                    evidence=f"{exc}. The host was not contacted.",
                                    impact="Internal addresses in public DNS help attackers map internal networks and enable DNS rebinding.",
                                    remediation="Move internal records to a private (split-horizon) DNS zone.")])
                    return pins[hostname]

            semaphore = asyncio.Semaphore(4)

            async def assess(host: dict[str, Any]) -> dict[str, Any]:
                async with semaphore:
                    pin = await pin_lookup(host["host"])
                    if pin is None:
                        return {**host, "services": [], "technologies": [], "tls": [], "ports": None, "status": "blocked"}
                    return await self._assess_host(host, pin, pin_lookup, options, add, send, evidence)

            assets = list(await asyncio.gather(*(assess(h) for h in hosts)))
            await send({"type": "phase", "phase": "services", "status": "done",
                        "message": f"{sum(len(a['services']) for a in assets)} web service(s) found"})

        # ---- 4. Risk ---------------------------------------------------------------
        ordered = risk.sort_findings(findings)
        value, grade = risk.score(ordered)
        counts = risk.count_by_severity(ordered)
        await send({"type": "phase", "phase": "risk", "status": "done",
                    "message": f"Risk score {value}/100 (grade {grade})", "score": value, "grade": grade})
        dns_public = {k: v for k, v in dns.items() if k != "evidence"}
        if sub_meta:
            dns_public["subdomain_discovery"] = {k: v for k, v in sub_meta.items() if k not in {"live", "historical"}}
        result = ScanResult(
            id=scan_id, target=domain, status="completed", started_at=started, finished_at=now_iso(),
            risk_score=value, grade=grade, counts=counts, asset_count=len(assets), lab=target.lab,
            options=options.model_dump(), assets=assets, inventory=inventory, dns=dns_public,
            findings=ordered, events=events, notes=notes,
        )
        return ScanOutput(result=result, evidence=evidence)

    async def _assess_host(self, host, pin: PinnedHost, pin_lookup, options: ScanOptions, add, send,
                           evidence: list[EvidenceRecord]) -> dict[str, Any]:
        name = host["host"]
        timeout = float(self.settings.scan_timeout_seconds)
        asset: dict[str, Any] = {**host, "addresses": list(pin.addresses), "services": [], "technologies": [],
                                 "tls": [], "ports": None}
        if options.http:
            result = await self.web_fn(pin, pin_lookup, ports=options.http_ports, timeout=timeout,
                                       max_bytes=self.settings.max_response_bytes, exposures=options.exposures)
            for service in result["services"]:
                service["technologies"] = fingerprint.fingerprint(service)
                await add(risk.http_findings(service))
                for tech in service["technologies"]:
                    if tech["name"] not in {t["name"] for t in asset["technologies"]}:
                        asset["technologies"].append({k: tech[k] for k in ("name", "category", "version", "outdated")})
                # Store header evidence through the Day 1 collector so the evidence model stays consistent.
                payload = {
                    "status_code": service["status_code"], "https_available": service["scheme"] == "https",
                    "headers": service.get("headers", {}), "connection_pinning": "pinned",
                    "validated_endpoints": [{"ip": ip} for ip in pin.addresses],
                }
                evidence.extend(HttpSecurityCollector(settings=self.settings)._from_response_dict(
                    name, payload, source=f"http_live_pinned:{service['url']}"))
                asset["services"].append({k: v for k, v in service.items() if k != "body_sample"})
                await send({"type": "service", "url": service["url"], "status": service["status_code"],
                            "server": service.get("server"), "title": service.get("title")})
            asset["http_errors"] = result.get("errors", [])
        if options.tls:
            tls_ports = sorted({s["port"] for s in asset["services"] if s["scheme"] == "https"})
            if not options.http:
                # Without HTTP discovery, probe the configured web ports (or 443) for TLS directly.
                tls_ports = sorted(set(options.http_ports or [443]))
            for port in tls_ports:
                info = await self.tls_fn(name, port, timeout, connect_host=pin.primary)
                if info.get("reachable"):
                    asset["tls"].append(info)
                    await add(risk.tls_findings(info))
                    cert = info.get("certificate") or {}
                    await send({"type": "tls", "host": name, "port": port, "protocol": info.get("protocol"),
                                "issuer": cert.get("issuer_cn"), "days_remaining": cert.get("days_remaining")})
        if options.ports and self.settings.allow_port_scan:
            result = await self.ports_fn(pin.primary, options.port_list)
            result["host"] = name
            asset["ports"] = result
            await add(risk.port_findings(name, result))
            await send({"type": "ports", "host": name, "open": [p["port"] for p in result["open"]]})
        live = asset["services"] or asset["tls"] or (asset["ports"] or {}).get("open")
        asset["status"] = "live" if live else "no-services"
        return asset
