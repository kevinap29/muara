# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes (active) |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub Issues.**

Report suspected vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

1. Go to the [Security tab](https://github.com/kevinap29/muara/security/advisories/new) of `kevinap29/muara`.
2. Select **Report a vulnerability**.
3. Include:
   - Affected Muara version / commit SHA
   - Deployment configuration (Docker Compose vs source, reverse proxy / tunnel setup)
   - Reproduction steps or minimal proof of concept (with secrets/tokens redacted)
   - Expected impact

We aim to acknowledge private reports within **72 hours** and coordinate remediation before public disclosure.

## Architecture & Security Controls

For documented security invariants (dual-port isolation, `AES-256-GCM` secret vault, SSRF/DNS-rebinding defenses, OAuth 2.1 `PKCE S256`, CSP/CSRF rules, redaction, and CI hygiene), see [docs/SECURITY.md](docs/SECURITY.md).
