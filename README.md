# Muara

**Where all your MCP servers meet. One OAuth 2.1 door, zero IdP.**

Muara is a self-hosted, single-binary, zero-IdP MCP gateway built on **.NET 10**, **DB-first SQLite WAL**, and an **embedded Svelte 5 Operator Dashboard**. It unifies 24/7 VPS upstreams and intermittent local upstreams behind dual-port isolation, built-in OAuth 2.1 (`PKCE S256`), flexible or pinned PATs, and Virtual Profiles (`/mcp`, `/mcp/{profile}`).

---

## Features (`v0.3.2`)

- **Dual-Port Isolation**
  - Public `:8200`: explicit default-deny allowlist serving `/mcp`, single-segment `/mcp/{profile}`, `/.well-known/*`, `/oauth/*`, and `/healthz` only (hard `404` on `/`, `/assets/*`, `/dashboard`, `/admin/*`, encoded separators, and unknown paths).
  - Admin `127.0.0.1:8201`: localhost-only Operator Dashboard, `/admin/api/*`, and SSE `/admin/api/events` protected by PBKDF2-HMAC-SHA256 passphrase auth (`310_000` iterations), `HttpOnly; SameSite=Strict` cookies, `X-Muara-CSRF`, `Host` allowlist, `Sec-Fetch-Site`, and fail-closed `Origin` checks.
- **Zero-IdP OAuth 2.1, DCR & PATs**
  - Built-in RFC 9728 (per-profile Protected Resource Metadata), RFC 8414 (Authorization Server Metadata), PKCE `S256`, atomic single-use auth codes, refresh-token family rotation with reuse revocation, and RFC 7009 `/oauth/revoke`.
  - Opt-in fail-closed RFC 7591 Dynamic Client Registration (`POST /oauth/register`, default disabled, live toggleable via Settings with confirmation + audit, dedicated IP rate limit, atomic global cap, TTL expiry, per-client `grant_types_json` enforcement, and conditional `registration_endpoint` advertisement).
  - Flexible master PATs (`profile_slug = NULL`) or pinned per-profile PATs (`403 PROFILE_SCOPE_MISMATCH` on other profiles).
- **Virtual Profiles, Streamable HTTP & Isolated `stdio` Upstreams**
  - Serve merged catalogs at `/mcp` (`default`) and custom subsets at `/mcp/{profile}` with collision-safe auto-prefixing (`{slug}__{tool}`), full JSON Schema 2020-12 / `outputSchema` / `StructuredContent` pass-through, bounded cursor pagination, per-upstream timeouts, circuit breaking, HTTP 404 session recovery, and graceful partial availability.
  - Opt-in `stdio` upstreams (`Muara__Security__AllowStdioUpstreams=true`, fail-closed executable and `AllowedStdioWorkingDirs` allowlists, shell/LOLBin denylist, `InheritEnvironmentVariables = false`, `workingDir` symlink containment, and redacted bounded stderr ring buffer).
- **Encrypted Secret Vault & SSRF Defense**
  - Upstream secrets encrypted at rest with `AES-256-GCM` (env override or auto-generated `/data/master.key` `0600`), DNS-rebinding `ConnectCallback` validation, `AllowAutoRedirect = false`, `UseProxy = false`, and permanent blocks on cloud metadata/link-local ranges (`169.254.0.0/16`, `fe80::/10`).
- **Embedded Operator Dashboard**
  - Svelte 5 Runes + Tailwind CSS v4 + Vite 8 Rolldown SPA compiled into 3 embedded assets (`index.html`, `css/app.css`, `js/app.js`) with per-request CSPRNG CSP nonces, zero external CDNs, and 6 tabs: **Overview**, **Upstreams**, **Profiles**, **Auth & Connectors**, **Live Audit**, and **Settings**.
- **Hardened VPS Container**
  - Non-root `10001:10001` multi-stage Docker image (`node:22-slim` -> `dotnet/sdk:10.0` -> `dotnet/aspnet:10.0`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `DOTNET_EnableDiagnostics=0`, and `256 MB` RAM limit.

---

## Quick Start

### Option 1: Docker Compose (Recommended for VPS)

```bash
cp deploy/.env.example deploy/.env
chmod 600 deploy/.env

docker compose -f deploy/docker-compose.yml build
docker compose -f deploy/docker-compose.yml run --rm --no-deps -T muara hash-passphrase
# Paste the output into deploy/.env as Muara__Security__OwnerPassphraseHash=...

docker compose -f deploy/docker-compose.yml up -d
```

Verify health and dual-port isolation:

```bash
curl -fsS http://127.0.0.1:8200/healthz
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8200/   # Expect 404
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8201/   # Expect 200
```

Access the Operator Dashboard over SSH tunnel:

```bash
ssh -N -L 8201:127.0.0.1:8201 user@your-vps
# Open http://127.0.0.1:8201/
```

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for Cloudflare Tunnel, `network_mode: host` pairing with co-located upstreams, and `/data` backup instructions.

### Option 2: Build & Run from Source (`.NET 10` + Node 22)

```powershell
npm --prefix frontend ci
npm --prefix frontend run check
npm --prefix frontend run build

dotnet build Muara.slnx -c Release
dotnet test Muara.slnx -c Release --no-build

# Generate OwnerPassphraseHash and start gateway
dotnet run --project src/Muara.Server -c Release --no-build -- hash-passphrase
dotnet run --project src/Muara.Server -c Release --no-build -- serve
```

> Note: Building `Muara.Server` fails fast with error `MUARA001` if `frontend` has not been built into `src/Muara.Server/wwwroot/`.

---

## Architecture & CLI

```text
src/Muara.Core      Leaf domain, CQRS/VSA, DB-first SQLite WAL, AES-256-GCM vault, SSRF policy
  ^
src/Muara.Proxy     Streamable HTTP proxy, session pool, circuit breaker, lossless catalog merger
  ^
src/Muara.Server    Dual-port Kestrel (:8200 / 127.0.0.1:8201), OAuth 2.1, Admin API, SSE, embedded UI
```

CLI commands:
- `muara serve` (default) — start dual-port gateway (requires `Muara__Security__OwnerPassphraseHash`).
- `muara --stdio [--profile <slug>]` — run local stdio gateway mode (zero Kestrel ports, no `OwnerPassphraseHash` required, logs on `stderr` only).
- `muara hash-passphrase` — generate PBKDF2-HMAC-SHA256 hash (`>= 12` chars; exits before touching `/data`).
- `muara --version` — print version (`0.3.2`).

### Connecting an MCP Client

```json
{
  "mcpServers": {
    "muara": {
      "serverUrl": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_PAT>"
      }
    }
  }
}
```

Use `/mcp/{profile}` (for example `/mcp/ide`) to expose a scoped Virtual Profile.

---

## Roadmap

- **`v0.1.0` (Released):** Core & proxy, DB-first SQLite WAL (`001_init.sql`), AES-256-GCM vault, dual-port isolation, static OAuth 2.1 + PKCE `S256`, flexible/pinned PATs, embedded Svelte 5 Operator Dashboard, non-root Docker/Compose, and 75 passing xUnit tests.
- **`v0.2.0` (Released):** SQLite DB-first migration `v2` (`002_v020_dcr_and_stdio.sql`), opt-in RFC 7591 Dynamic Client Registration (`POST /oauth/register`), `muara --stdio [--profile <slug>]` local gateway mode, isolated `stdio` upstreams (`InheritEnvironmentVariables = false`, allowlist, redacted stderr ring buffer), `GET /admin/api/capabilities`, Dashboard UI updates, and 96 passing xUnit tests.
- **`v0.2.1` (Released):** Tool Inspector (`GET /admin/api/upstreams/{idOrSlug}/tools` + modal), `ProfilesTab` full endpoint URLs, live `oauth_clients_changed` SSE sync, Operator-Grade UI de-slop, `.github/workflows/release.yml` (`linux-x64` + `linux-arm64` + `SHA256SUMS.txt`), native `systemd` VPS guide, and 100 passing xUnit tests.
- **`v0.2.2` (Released):** Chromium OAuth 2.1 `form-action` fix (`200 OK` zero-JS HTML redirect trampoline + strict `GET` `form-action 'self'`), out-of-the-box Gemini Web / Claude Web / ChatGPT-Codex Web / loopback redirect presets, quiet default EF Core SQL logging, cross-OS release artifacts (`linux-x64`, `linux-arm64`, `osx-arm64`, `win-x64`), multi-arch GHCR `docker-release` job, and 103 passing xUnit tests.
- **`v0.2.3` (Released):** Audit attribution (`upstream_slug`/`transport_type` on all tool calls), `GET /mcp/{profile?}` SSE anti-buffering + `: ok\n\n` keepalive behind Cloudflare, `OwnedClientTransport` subprocess cleanup & bounded dispose, `McpSessionRegistry` `LastSeenUtc` + concurrent fan-out, delete-vs-discovery race guard, IPv6 `/64` rate-limit bucketing + `TrustedProxyNetworks`, static `oauth_tokens` pruning, opt-in RAM-only Live Payload Inspector (`64` / `4 KB`, redacted, default `OFF`), `DELETE`/`PUT` PAT & OAuth clients, CI NuGet vuln JSON fail-gate, enriched `Overview` + 3-ribbon Confluence M favicon + `Antigravity` snippet preset + `Pause`/`Play` icon parity + modular Svelte 5 UI polish, and 112 passing xUnit tests.
- **`v0.3.0` (Released):** SQLite DB-first migration `v3` (`003_v030_settings_and_audit_clients.sql`: `settings` table, `oauth_clients.grant_types_json`, `audit_logs.client_id`/`actor_name` + `ix_audit_logs_client_ts`), lock-free `IGatewaySettingsProvider` live-apply runtime settings (`14` allowlisted keys across live/sensitive/restart-required tiers + `16` read-only env/security posture keys, `GET/PUT/DELETE /admin/api/settings`, zero-payload SSE `settings_changed`, audit trail), immediate health-probe wakeup & live circuit-breaker/DCR rate-limiter updates, OAuth `grant_types` enforcement (`400 unauthorized_client` when `refresh_token` disallowed), per-client/PAT Live Audit actor attribution & click-to-filter, fail-closed `AllowedStdioWorkingDirs`, SSE keepalive body-feature restore & `SemaphoreSlim` serialization, `docs/DESIGN.md` design system canon, 6th **Settings** Dashboard tab, and 120 passing xUnit tests.
- **`v0.3.1` (Released):** Accurate `Security.MasterKey` posture readout (`"configured (env)"` vs `"configured (file)"` when `/data/master.key` exists vs `"missing"`), top-right `Reset` button alignment for multi-line `AllowedRedirectUriPatterns`, cross-platform in-process host reload (`MuaraServerRunner`, `ServerRestartCoordinator`, bounded TCP re-bind retry, zero subprocesses) + `POST /admin/api/system/restart` (`:8201` Admin + CSRF + `10s` cooldown + `system.restart` audit) wired to an interactive **Restart Muara** confirmation flow in `SettingsTab`, and 125 passing xUnit tests.
- **`v0.3.2` (Released):** Periodic `20s` `GET /mcp` SSE heartbeats (`IAsyncDisposable`, sync/async write gate, unflushed `PipeWriter` tracking, linked `ApplicationStopping`), bounded in-memory `BoundedSseEventStreamStore` (`128` streams / `64` events / `64 KiB` / `15m` TTL + `McpGetRateLimiter` `60/min`) for `Last-Event-ID` resumability, `PosixSignalRegistration` SIGTERM/SIGINT shutdown guard, restart audit-cancel rollback, `409` vs `429` + `bootId`/`previousBootId` handshake, `8s` `HostOptions.ShutdownTimeout`, hardened `Security.MasterKey` file-size/exception check, Settings UI restart locking, and 133 passing xUnit tests.

## Documentation

- Architecture overview: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Design system & prototype canon: [docs/DESIGN.md](docs/DESIGN.md)
- Security controls & invariants: [docs/SECURITY.md](docs/SECURITY.md)
- VPS Docker & Tunnel deployment: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- Changelog & release history: [CHANGELOG.md](CHANGELOG.md)
- Security vulnerability reporting: [SECURITY.md](SECURITY.md)
- Contributing & versioning guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Contributor & agent rules: [AGENTS.md](AGENTS.md)

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright (c) 2026 Muara Project.
