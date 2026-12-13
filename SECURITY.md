# Security policy

## Responsible use

SurfaceWatch is for assessing systems you own or have explicit written permission to test.
It is deny-by-default (`AUTHORIZED_DOMAINS`), requires per-scan consent, and only performs
non-intrusive checks (DNS queries, GET/HEAD requests, TLS handshakes and, when opted in,
TCP connects). Do not use it against third-party systems without authorization.

For practice, use the built-in local lab (`surfacewatch demo` or `surfacewatch serve --lab`).

## Reporting a vulnerability in SurfaceWatch

Please report security issues privately through
[GitHub private vulnerability reporting](https://github.com/siuee/SurfaceWatch/security/advisories/new)
rather than a public issue. Include steps to reproduce and the affected version.

Areas of particular interest:

- Ways to make SurfaceWatch connect to a private, loopback or metadata address (SSRF, DNS rebinding, redirects)
- Ways to scan a host outside `AUTHORIZED_DOMAINS`
- Script injection through scan results in the dashboard or HTML reports

## Supported versions

Only the latest release on `master` receives fixes.
