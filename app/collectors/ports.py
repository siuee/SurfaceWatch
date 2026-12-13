"""Light TCP connect scan of commonly exposed service ports (opt-in).

Only a full TCP handshake is made (no SYN tricks, no payloads); a short banner is
read if the service speaks first (SSH, FTP, SMTP...). The caller passes the pinned
IP address, never a hostname, so DNS cannot be rebound mid-scan.
"""

from __future__ import annotations

import asyncio
from typing import Any

COMMON_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2375: "docker-api",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}


async def _check(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    banner = None
    try:
        data = await asyncio.wait_for(reader.read(256), 1.0)
        banner = data.decode("utf-8", "replace").strip()[:200] or None
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1.0)
        except (OSError, asyncio.TimeoutError):
            pass
    return {"port": port, "service": COMMON_PORTS.get(port, "unknown"), "banner": banner}


async def scan_ports(host: str, ports: list[int] | None = None, timeout: float = 1.5, concurrency: int = 50) -> dict[str, Any]:
    ports = sorted(set(ports or COMMON_PORTS))
    semaphore = asyncio.Semaphore(concurrency)

    async def run(port: int):
        async with semaphore:
            return await _check(host, port, timeout)

    results = await asyncio.gather(*(run(p) for p in ports))
    return {"host": host, "scanned": len(ports), "open": [r for r in results if r]}
