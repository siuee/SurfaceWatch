"""A deliberately misconfigured local web server to practise against safely.

It only listens on 127.0.0.1. It returns weak headers, version banners, insecure
cookies, permissive CORS and fake "exposed" files so every SurfaceWatch check has
something to find. No real secrets are served.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import ssl
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logger = logging.getLogger(__name__)

# Errors that are normal on a lab port that gets port-scanned and probed with the
# wrong protocol: plain TCP connects, plain HTTP on the TLS port, client resets.
QUIET_ERRORS = (ssl.SSLError, ConnectionResetError, BrokenPipeError, ConnectionAbortedError, TimeoutError)


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:  # noqa: D401
        error = sys.exc_info()[1]
        if isinstance(error, QUIET_ERRORS):
            return
        logger.warning("Lab server error from %s: %r", client_address, error)

PAGES = {
    "/": (200, "text/html", """<!doctype html><html><head><title>Acme Corp Intranet (SurfaceWatch Lab)</title>
<meta name="generator" content="WordPress 5.2.4">
<script src="/static/jquery-1.12.4.min.js"></script></head>
<body><h1>Acme Corp</h1><p>Welcome to the deliberately vulnerable SurfaceWatch lab.</p>
<link rel="stylesheet" href="/wp-content/themes/acme/style.css"></body></html>"""),
    "/.git/HEAD": (200, "text/plain", "ref: refs/heads/main\n"),
    "/.env": (200, "text/plain", "APP_ENV=production\nDB_PASSWORD=lab-fake-password-not-real\nAPI_KEY=lab-fake-key\n"),
    "/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /admin\n"),
}


class LabHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29 (Ubuntu)"
    sys_version = ""

    def log_message(self, *args) -> None:  # keep test output quiet
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        status, ctype, body = PAGES.get(path, (404, "text/html", "<html><title>404</title>Not found</html>"))
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/5.6.40")
        if path == "/":
            self.send_header("Set-Cookie", "PHPSESSID=lab123; path=/")
            self.send_header("Set-Cookie", "theme=dark; path=/; HttpOnly")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(data)


def make_self_signed(host: str = "localhost", days_valid: int = 10, key_size: int = 2048) -> tuple[str, str]:
    """Create a throwaway self-signed certificate. Returns (cert_path, key_path)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SurfaceWatch Lab")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=days_valid))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    folder = tempfile.mkdtemp(prefix="surfacewatch-lab-")
    cert_path, key_path = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    return cert_path, key_path


class Lab:
    """Runs the lab HTTP (and optional HTTPS) servers in background threads."""

    def __init__(self, http_port: int = 8088, https_port: int | None = 8443, host: str = "127.0.0.1") -> None:
        self.host = host
        self.http_server = QuietServer((host, http_port), LabHandler)
        self.https_server = None
        if https_port is not None:
            self.https_server = QuietServer((host, https_port), LabHandler)
            cert, key = make_self_signed("localhost", days_valid=10)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            self.https_server.socket = context.wrap_socket(
                self.https_server.socket, server_side=True, do_handshake_on_connect=False)
        self._threads: list[threading.Thread] = []

    @property
    def http_port(self) -> int:
        return self.http_server.server_address[1]

    @property
    def https_port(self) -> int | None:
        return self.https_server.server_address[1] if self.https_server else None

    def start(self) -> "Lab":
        for server in filter(None, (self.http_server, self.https_server)):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def stop(self) -> None:
        for server in filter(None, (self.http_server, self.https_server)):
            server.shutdown()
            server.server_close()
