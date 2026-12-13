"""SurfaceWatch command line interface.

    surfacewatch demo                       # start the local lab and scan it
    surfacewatch scan example.com --yes     # scan an authorized domain
    surfacewatch serve --lab                # dashboard + API (+ lab target)
    surfacewatch lab                        # run only the vulnerable lab server
    surfacewatch history / show <id>        # browse stored scans
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from typing import Any, Sequence

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}
GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "bold red", "F": "bold white on red"}
BANNER = r"""
  ____              __                __        __    _       _
 / ___| _   _ _ __ / _| __ _  ___ ___ \ \      / /_ _| |_ ___| |__
 \___ \| | | | '__| |_ / _` |/ __/ _ \ \ \ /\ / / _` | __/ __| '_ \
  ___) | |_| | |  |  _| (_| | (_|  __/  \ V  V / (_| | || (__| | | |
 |____/ \__,_|_|  |_|  \__,_|\___\___|   \_/\_/ \__,_|\__\___|_| |_|
"""
NOTICE = ("Only scan systems you own or have explicit written permission to assess. "
          "Unauthorized scanning may be illegal.")


def _ports(value: str) -> list[int]:
    try:
        ports = [int(p) for p in value.split(",") if p.strip()]
    except ValueError:
        raise argparse.ArgumentTypeError("ports must be comma separated integers") from None
    if not ports or any(not 1 <= p <= 65535 for p in ports):
        raise argparse.ArgumentTypeError("ports must be between 1 and 65535")
    return ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="surfacewatch", description="Attack surface intelligence for authorized targets")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan an authorized domain")
    scan.add_argument("domain")
    scan.add_argument("--yes", "-y", action="store_true", help="confirm you are authorized to assess the target")
    scan.add_argument("--ports", action="store_true", help="also run a TCP connect scan of common ports")
    scan.add_argument("--port-list", type=_ports, help="custom ports for --ports, e.g. 22,80,443")
    scan.add_argument("--http-ports", type=_ports, help="web ports to probe instead of 443/80")
    scan.add_argument("--no-subdomains", action="store_true", help="skip subdomain discovery")
    scan.add_argument("--no-tls", action="store_true")
    scan.add_argument("--max-subdomains", type=int, default=25)
    scan.add_argument("--format", choices=["table", "json", "md", "html"], default="table")
    scan.add_argument("--output", "-o", help="write the report to this file")
    scan.add_argument("--no-save", action="store_true", help="do not store the scan in the database")
    scan.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                      help="exit with status 2 if a finding of this severity or worse exists (for CI)")

    demo = sub.add_parser("demo", help="start the local vulnerable lab and scan it")
    demo.add_argument("--format", choices=["table", "json", "md", "html"], default="table")
    demo.add_argument("--output", "-o")

    serve = sub.add_parser("serve", help="run the API and dashboard")
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)
    serve.add_argument("--lab", action="store_true", help="also run the local lab and allow scanning 'localhost'")

    lab = sub.add_parser("lab", help="run the deliberately vulnerable lab server")
    lab.add_argument("--http-port", type=int, default=None)
    lab.add_argument("--https-port", type=int, default=None)

    history = sub.add_parser("history", help="list stored scans")
    history.add_argument("target", nargs="?")
    history.add_argument("--limit", type=int, default=20)

    show = sub.add_parser("show", help="show a stored scan")
    show.add_argument("scan_id")
    show.add_argument("--format", choices=["table", "json", "md", "html"], default="table")
    show.add_argument("--output", "-o")
    return parser


# ----------------------------------------------------------------------------------
def _store():
    from app.database.base import Base
    from app.database.session import get_engine, get_session_factory
    from app.services.scan_store import ScanStore

    Base.metadata.create_all(bind=get_engine())
    return ScanStore(get_session_factory())


def render_result(console: Console, result) -> None:
    grade_style = GRADE_STYLE.get(result.grade or "", "bold")
    head = Table.grid(padding=(0, 3))
    head.add_row(Text("Target", style="dim"), Text("Risk score", style="dim"), Text("Grade", style="dim"),
                 Text("Assets", style="dim"), Text("Findings", style="dim"))
    head.add_row(Text(result.target, style="bold cyan"), Text(f"{result.risk_score}/100", style="bold"),
                 Text(result.grade or "-", style=grade_style), Text(str(result.asset_count)),
                 Text("  ".join(f"{k}:{v}" for k, v in result.counts.items() if v) or "none"))
    console.print(Panel(head, title="[bold]SurfaceWatch result", border_style="cyan"))

    assets = Table(title="Assets", header_style="bold magenta", expand=True)
    for col in ("Host", "Addresses", "Web services", "Technologies"):
        assets.add_column(col, overflow="fold")
    for asset in result.assets:
        services = "\n".join(f"{s['url']} [{s['status_code']}]" for s in asset.get("services", [])) or asset.get("status", "-")
        techs = ", ".join(f"{t['name']} {t.get('version') or ''}".strip() for t in asset.get("technologies", [])) or "-"
        assets.add_row(asset["host"], ", ".join(asset.get("addresses", [])) or "-", services, techs)
    console.print(assets)

    if result.findings:
        table = Table(title="Findings", header_style="bold magenta", expand=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Finding", overflow="fold")
        table.add_column("Asset", overflow="fold")
        table.add_column("Confidence", no_wrap=True)
        for f in result.findings:
            table.add_row(Text(f.severity.value.upper(), style=SEV_STYLE[f.severity.value]), f.title, f.asset, f.confidence)
        console.print(table)
    else:
        console.print("[green]No findings.[/green]")
    for note in result.notes:
        console.print(f"[dim]note: {note}[/dim]")


def _emit_report(console: Console, result, fmt: str, output: str | None) -> None:
    from app.services import reports

    if fmt == "table" and not output:
        render_result(console, result)
        return
    renderer = reports.RENDERERS["json" if fmt == "table" else fmt][0]
    text = renderer(result)
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
        console.print(f"[green]Report written to {output}[/green]")
        if fmt == "table":
            render_result(console, result)
    else:
        sys.stdout.write(text)


async def run_scan(console: Console, domain: str, options, save: bool = True):
    from app.core.config import get_settings
    from app.services.scan_engine import ScanEngine
    from app.services.scope import authorize_scan_target

    settings = get_settings()
    target = authorize_scan_target(domain, settings)
    engine = ScanEngine(settings)
    lines: list[Text] = []
    phase = Text("starting...", style="bold cyan")
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    tick = {"i": 0}

    def view():
        tick["i"] += 1
        spinner = Text(frames[tick["i"] % len(frames)] + " ", style="bold magenta")
        return Panel(Group(spinner + phase, *lines[-12:]), title=f"[bold]Scanning {target.hostname}",
                     border_style="magenta")

    async def emit(event: dict[str, Any]) -> None:
        kind = event.get("type")
        if kind == "phase":
            phase.plain = f"{event['phase']}: {event.get('message', '')}"
            if event.get("status") in {"done", "skipped"}:
                lines.append(Text(f"✔ {event.get('message', '')}", style="green"))
        elif kind == "finding":
            lines.append(Text(f"  ! [{event['severity'].upper()}] {event['title']}", style=SEV_STYLE[event["severity"]]))
        elif kind == "asset":
            lines.append(Text(f"  + discovered {event['host']}", style="cyan"))
        elif kind == "service":
            lines.append(Text(f"  ~ {event['url']} -> {event['status']}", style="blue"))
        elif kind == "log":
            lines.append(Text(f"  ? {event['message']}", style="yellow"))

    store = _store() if save else None
    scan_id = None
    if store:
        import uuid
        scan_id = str(uuid.uuid4())
        store.create(scan_id, target.hostname, options.model_dump(), target.lab)
        store.set_status(scan_id, "running")
    try:
        with Live(view(), console=console, refresh_per_second=12, transient=True, get_renderable=view):
            output = await engine.run(target, options, emit=emit, scan_id=scan_id)
    except BaseException as exc:
        if store and scan_id:
            store.set_status(scan_id, "failed", f"{type(exc).__name__}: {exc}")
        raise
    if store:
        store.complete(output.result, output.evidence)
    return output.result


def _confirm(console: Console, domain: str, assume_yes: bool) -> bool:
    console.print(Panel(NOTICE, title="[bold yellow]Authorization required", border_style="yellow"))
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        console.print("[red]Pass --yes to confirm authorization in non-interactive mode.[/red]")
        return False
    answer = console.input(f"Do you own [bold]{domain}[/bold] or have written permission to assess it? [y/N] ")
    return answer.strip().lower() in {"y", "yes"}


def cmd_scan(args, console: Console) -> int:
    from app.core.authorization import AuthorizationError
    from app.core.domain import DomainValidationError
    from app.schemas.scan import SEVERITY_ORDER, ScanOptions

    if not _confirm(console, args.domain, args.yes):
        return 1
    try:
        options = ScanOptions(subdomains=not args.no_subdomains, tls=not args.no_tls, ports=args.ports,
                              port_list=args.port_list, http_ports=args.http_ports, max_subdomains=args.max_subdomains)
    except ValueError as exc:
        console.print(f"[red]Invalid options: {exc}[/red]")
        return 1
    try:
        result = asyncio.run(run_scan(console, args.domain, options, save=not args.no_save))
    except (DomainValidationError, AuthorizationError) as exc:
        console.print(f"[bold red]Refused:[/bold red] {exc}")
        return 1
    _emit_report(console, result, args.format, args.output)
    if args.fail_on:
        threshold = [s.value for s in SEVERITY_ORDER].index(args.fail_on)
        worst = [s.value for s in SEVERITY_ORDER][: threshold + 1]
        if any(result.counts.get(s, 0) for s in worst):
            return 2
    return 0


def cmd_demo(args, console: Console) -> int:
    from app.core.config import get_settings, reset_settings_cache
    from app.lab import Lab
    from app.schemas.scan import ScanOptions

    os.environ["ENABLE_LAB_TARGET"] = "true"
    reset_settings_cache()
    settings = get_settings()
    console.print(Text(BANNER, style="bold cyan"))
    try:
        lab = Lab(settings.lab_http_port, settings.lab_https_port).start()
    except OSError as exc:
        console.print(f"[red]Could not start the lab on ports {settings.lab_http_port}/{settings.lab_https_port}: {exc}[/red]")
        return 1
    console.print(f"[dim]Lab running on http://127.0.0.1:{lab.http_port} and https://127.0.0.1:{lab.https_port}[/dim]")
    try:
        result = asyncio.run(run_scan(console, "localhost", ScanOptions(ports=True, port_list=[22, 80, 443, 3306, 6379,
                                                                                                    lab.http_port, lab.https_port])))
    finally:
        lab.stop()
    _emit_report(console, result, args.format, args.output)
    return 0


def cmd_lab(args, console: Console) -> int:
    import time

    from app.core.config import get_settings
    from app.lab import Lab

    settings = get_settings()
    lab = Lab(args.http_port or settings.lab_http_port, args.https_port or settings.lab_https_port).start()
    console.print(Panel(f"Vulnerable lab listening on http://127.0.0.1:{lab.http_port} and "
                        f"https://127.0.0.1:{lab.https_port}\nScan it with ENABLE_LAB_TARGET=true and target 'localhost'.\n"
                        "Press Ctrl+C to stop.", title="SurfaceWatch lab", border_style="magenta"))
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        lab.stop()
    return 0


def cmd_serve(args, console: Console) -> int:
    import uvicorn

    from app.core.config import get_settings, reset_settings_cache

    lab = None
    if args.lab:
        from app.lab import Lab

        os.environ["ENABLE_LAB_TARGET"] = "true"
        reset_settings_cache()
        settings = get_settings()
        lab = Lab(settings.lab_http_port, settings.lab_https_port).start()
    settings = get_settings()
    host, port = args.host or settings.host, args.port or settings.port
    console.print(Text(BANNER, style="bold cyan"))
    console.print(f"Dashboard: [bold]http://{host}:{port}/[/bold]   API docs: http://{host}:{port}/docs")
    if host not in {"127.0.0.1", "localhost", "::1"}:
        console.print("[yellow]Warning: the API has no authentication; binding beyond localhost exposes it.[/yellow]")
    try:
        uvicorn.run("app.main:create_app", factory=True, host=host, port=port, log_level=settings.log_level.lower())
    finally:
        if lab:
            lab.stop()
    return 0


def cmd_history(args, console: Console) -> int:
    rows = _store().list(args.target, args.limit)
    table = Table(title="Scan history", header_style="bold magenta")
    for col in ("ID", "Target", "Status", "Started", "Score", "Grade", "Findings"):
        table.add_column(col)
    for row in rows:
        table.add_row(row.id[:8], row.target, row.status, row.started_at, str(row.risk_score if row.risk_score is not None else "-"),
                      Text(row.grade or "-", style=GRADE_STYLE.get(row.grade or "", "")), str(sum(row.counts.values())))
    console.print(table if rows else "[dim]No scans yet.[/dim]")
    return 0


def cmd_show(args, console: Console) -> int:
    store = _store()
    scan_id = args.scan_id
    if len(scan_id) < 36:
        matches = [s.id for s in store.list(limit=500) if s.id.startswith(scan_id)]
        if len(matches) != 1:
            console.print("[red]Scan not found (or prefix is ambiguous).[/red]")
            return 1
        scan_id = matches[0]
    result = store.get(scan_id)
    if result is None:
        console.print("[red]Scan not found.[/red]")
        return 1
    _emit_report(console, result, args.format, args.output)
    return 0


COMMANDS = {"scan": cmd_scan, "demo": cmd_demo, "lab": cmd_lab, "serve": cmd_serve, "history": cmd_history, "show": cmd_show}


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(stderr=args.command in {"scan", "show", "demo"} and getattr(args, "format", "table") != "table"
                      and not getattr(args, "output", None))
    return COMMANDS[args.command](args, console)


if __name__ == "__main__":
    raise SystemExit(main())
