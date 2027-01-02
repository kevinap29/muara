# Muara — Architecture Overview (`v0.3.0` — Complete)

**Muara** is a self-hosted, single-binary, zero-IdP MCP gateway built on `.NET 10` (`net10.0`) and DB-first SQLite WAL. It unifies 24/7 VPS upstreams and intermittent local upstreams behind one OAuth 2.1 entry point and Virtual Profiles (`/mcp`, `/mcp/{profile}`).

> Brand rule: strictly **Muara** (no `"MCP"` suffix in product names, UI headers, logos, or wordmarks).

## Solution Layout & Dependency Direction

Zero circular references are enforced across projects in `Muara.slnx`:

```text
src/Muara.Core      (LEAF — zero references to Proxy or Server)
  ^
src/Muara.Proxy     (references Muara.Core only)
  ^
src/Muara.Server    (Dual-port Kestrel, OAuth 2.1, PATs, Admin API, SSE, CLI, embedded UI)

tests/Muara.Tests   (xUnit unit & Kestrel Streamable HTTP / stdio / DCR / Settings / OAuth grants / audit actors / UI tests — 120 tests)
tests/Muara.Tests.FakeStdioServer (zero-NuGet net10.0 fake JSON-RPC subprocess for stdio tests)
frontend/           (Svelte 5 Runes + Tailwind v4 + Vite 8 Rolldown -> embedded src/Muara.Server/wwwroot/)
deploy/             (3-stage non-root Dockerfile 10001:10001 + docker-compose.yml + .env.example)
db/migrations/      (DB-first sequential SQLite schema: 001_init.sql -> 002_v020_dcr_and_stdio.sql -> 003_v030_settings_and_audit_clients.sql)
```

### `src/Muara.Core`
- **Primitives & Config:** `MuaraVersion`, `MuaraConstants`, `MuaraError`, `Result` / `Result<T>`, `MuaraOptions`, `MuaraOptionsBinder` (replace semantics + fail-closed `[]` arrays), `GatewaySettings` (`SettingKeyRegistry`, `RedirectUriPatternValidator`, `GatewaySettingsSnapshot`, `IGatewaySettingsProvider`).
- **Security & Redaction:** `OutputRedactor` (`Bearer`, `mur_*`, `haspra_*`, `vlt_*`, `PRIVATE KEY`), `UpstreamUrlValidator` (SSRF policy), `AesGcmSecretVault` (`AES-256-GCM`, env master key or `/data/master.key` `0600`).
- **CQRS / VSA:** Custom `IMediator` (registered `Scoped`) + `ValidationBehavior` (`FluentValidation`), vertical slices under `Features/Upstreams/` and `Features/Profiles/` (diff-based profile upstream reconciliation).
- **Persistence (DB-First Strict):** Sequential embedded `db/migrations/001_init.sql` + `002_v020_dcr_and_stdio.sql` + `003_v030_settings_and_audit_clients.sql` (`PRAGMA user_version = 3`) executed per migration inside a transaction by `DbFirstSchemaInitializer` (`0->1->2->3`, `2->3`, `>=3` no-op, `>3` fail-fast). EF Core (`MuaraDbContext`) is strictly query/mapping only; EF Core Code-First migrations and direct DB CLIs (`sqlite3`) are forbidden.
  - Tables (10): `upstreams`, `profiles`, `profile_upstreams`, `pats`, `oauth_clients`, `oauth_auth_codes`, `oauth_tokens`, `admin_sessions`, `audit_logs`, `settings`.
  - Seed: `prof_default` (`slug = 'default'`, mapped to `/mcp`).
  - Pragmas via `SqlitePragmaConnectionInterceptor`: `busy_timeout = 5000`, `synchronous = NORMAL`, `foreign_keys = ON` (`journal_mode = WAL` set during initialization).

### `src/Muara.Proxy`
- `UpstreamSessionPool`: Reusable Streamable HTTP `McpClient` sessions with `SocketsHttpHandler` (`AllowAutoRedirect = false`, `UseProxy = false`, DNS-rebinding `ConnectCallback` IP validation, disposal guard).
- `StreamableHttpUpstreamClient`: Bounded cursor pagination (`MaxDiscoveryPages = 50`, duplicate-cursor guard), separate discovery vs call timeout `CancellationTokenSource`s, lossless `CallToolResult` pass-through, and strict HTTP 404 session-reset retry (`ClientTransportClosedException` / `HttpRequestException`).
- `ToolCatalogMerger`: Lossless cloning of tool definitions (including `Execution` and `Icons`) + `none` / `prefix` / `auto` collision-only prefixing (`{slug}__{tool}`).
- `UpstreamCircuitBreaker`: Per-upstream health state machine (`unknown` -> `online` / `degraded` / `offline` / `paused`) with clean `Remove(slug)`.
- `ToolCatalogAggregator`: Virtual Profile catalog assembly, per-upstream singleflight refresh with monotonic generation guard, full metadata fingerprinting, graceful partial availability, health persistence, and `CatalogChanged` notification hook.
- `McpErrorResultBuilder`: Structured `CallToolResult { IsError = true }` payload (`errorCode`, `upstream`, `profile`, `message`, `retryable`) with zero raw `ex.Message` and zero-wire-impact `ConditionalWeakTable` tagging (`IsGatewayError`).
- `StdioUpstreamClient`, `StdioStderrRingBuffer` & `CompositeUpstreamProxyClient`: Opt-in isolated `stdio` subprocess transport (`InheritEnvironmentVariables = false`, `GetDefaultEnvironmentVariables()`, `StdioUpstreamPolicy`, bounded redacted stderr ring buffer `64` lines / `256` B, `JsonException` eviction, race-free dispose); routes `streamable_http` vs `stdio` behind `IUpstreamProxyClient`.

### `src/Muara.Server`
- **CLI & Host (`Program.cs`, `MuaraHostBuilder.cs`, `Cli/`):** `muara --version`, `muara hash-passphrase` (PBKDF2-HMAC-SHA256, `310_000` iterations, masked/stdin, exits **before** DB/`master.key`), and `muara serve` (fail-closed on missing/invalid `OwnerPassphraseHash`, `PublicPort != AdminPort`, `1 MiB` body cap, `AddServerHeader = false`).
- **Dual-Port Isolation & Middleware Order:** `CaptureDirectPeer` -> conditional `UseForwardedHeaders` (`TrustProxyHeaders == true`, `.NET 10` `KnownIPNetworks`, loopback `KnownProxies`, `ForwardLimit = 2`) -> `DualPortIsolationMiddleware` (public `:8200` explicit default-deny allowlist; admin `127.0.0.1:8201` `Host` allowlist + `Sec-Fetch-Site` + `Origin` + disjoint `404` on `/mcp|/oauth|/.well-known`) -> `AdminSessionAuthMiddleware` -> `UsePublicMcpAuth` -> endpoints.
- **Public Streamable HTTP & Auth:** Single `app.MapMcp("/mcp/{profile?}")` (`Stateless = false`, `PerSessionExecutionContext = false`, `EnableLegacySse = false`, boot-bound `SessionIdleMinutes` default `30m` & `MaxIdleSessionCount` default `200`); `McpSessionRegistry` (cross-profile `Mcp-Session-Id` guard, lazy `McpServer` registration, idle eviction, non-blocking `CatalogChanged` -> `ToolListChangedNotification`); RFC 9728 + RFC 8414 (exact `issuer` + `S256`), `/oauth/authorize` (passphrase consent, `Referrer-Policy: same-origin`, `form-action 'self'` + `200 OK` redirect trampoline, CSRF), `/oauth/token` (PKCE `S256`, per-client `grant_types_json` enforcement, atomic auth-code consume, refresh family revocation, dual-auth reject), `/oauth/revoke` (RFC 7009); flexible/pinned `mur_live_*` PATs (`403 PROFILE_SCOPE_MISMATCH`, 60s `last_used_utc` throttle).
- **Admin API, Runtime Settings, SSE & Probes:** `/admin/api/{auth,overview,capabilities,upstreams,profiles,pats,oauth-clients,audit,settings,events}` (reserved profile slugs `sse`/`message`, atomic profile delete + token/code revoke, lock-free `GatewaySettingsProvider` with `Default -> .env -> SQLite` precedence); SSE via `TypedResults.ServerSentEvents` (cap `32` total / `8` per session, `X-Accel-Buffering: no`, `20s` heartbeat, logout disconnect, zero-payload `settings_changed` & `oauth_clients_changed`); `UpstreamHealthProbeService` live-interval polling with linked-CTS wakeup + hourly retention pruning (`oauth_auth_codes` >1d, `oauth_tokens` >1d, `admin_sessions` >7d, `audit_logs` >30d).
- **Embedded Operator Dashboard (`AdminUiAssets.cs`, `frontend/`):** Standalone Svelte 5.63+ Runes + Tailwind CSS v4 + Vite 8 Rolldown SPA (`codeSplitting: false`, `cssCodeSplit: false`, `strip-crossorigin`) compiled deterministically into 3 `.gitignored` embedded files (`index.html`, `css/app.css`, `js/app.js`) guarded by MSBuild `VerifyEmbeddedAdminUi` (`MUARA001`). `GET /` serves per-request CSPRNG CSP nonces + `?v=` cache-busting; `GET /assets/{*path}` allowlists strictly those 2 assets (hard `404` on misses and on `:8200`). 6 dark-only tabs (`Overview`, `Upstreams`, `Profiles`, `Auth & Connectors`, `Live Audit`, `Settings`) governed by `docs/DESIGN.md`, with `<svelte:boundary>`, `{@attach}` `<dialog>`s, and `Object.create(null)` SSE `audit_entry` deduplication (cap `200`).

## Locked `v0.3.0` Structured Error Codes
- `UPSTREAM_OFFLINE`, `UPSTREAM_PAUSED`, `UPSTREAM_TIMEOUT`, `UPSTREAM_PROTOCOL_ERROR`
- `PROFILE_NOT_FOUND`, `PROFILE_SCOPE_MISMATCH` (auth layer `403`), `TOOL_NOT_FOUND`
- `VALIDATION_FAILED`, `CONFLICT`, `NOT_FOUND`, `SSRF_BLOCKED`, `SECRET_VAULT_ERROR`
- `DCR_DISABLED` (`403`), `DCR_QUOTA_EXCEEDED` (`429`), `STDIO_DISABLED` (`403`), `STDIO_COMMAND_BLOCKED` (`400`), `INVALID_WORKING_DIRECTORY` (`400`)
- `SETTING_READ_ONLY` (`400`), `UNKNOWN_SETTING_KEY` (`400`), `SENSITIVE_CONFIRMATION_REQUIRED` (`400`)

## Release Roadmap (`v0.1.0`–`v0.3.0` Complete)
1. **PR 1 (`feat/v0.1-core-proxy-profiles-and-vault` — MERGED `6c5d016`):** Repo scaffold, DB-first SQLite WAL (`001_init.sql`), leaf `Muara.Core`, `AesGcmSecretVault`, `Muara.Proxy`, and xUnit + in-memory Kestrel integration tests (`40` tests).
2. **PR 2 (`feat/v0.1-dual-port-oauth21-and-admin-api` — MERGED `1e0148d`):** `Muara.Server` dual-port Kestrel (`:8200` public MCP/OAuth/healthz vs `127.0.0.1:8201` Admin UI/API/SSE), static OAuth 2.1 clients + PKCE `S256` + refresh family rotation, flexible/pinned PATs, rate limiter/CSP/Origin/XFF guards, CLI (`serve`, `hash-passphrase`, `--version`), and SHA-pinned `ci.yml` (`60` tests).
3. **PR 3 (`feat/v0.1-operator-dashboard-and-docker-vps` — MERGED `74c8458`):** Embedded Svelte 5 + Tailwind v4 + Vite 8 Operator Dashboard (5 tabs), `VerifyEmbeddedAdminUi` (`MUARA001`), non-root `deploy/Dockerfile` (`10001:10001`) + `docker-compose.yml` + `docs/DEPLOYMENT.md`, and 4-job SHA-pinned `ci.yml` (`75` tests).
4. **PR 4 (`feat/v0.2-db-migration-and-stdio-transport` — MERGED `606a15d`):** `002_v020_dcr_and_stdio.sql` (`PRAGMA user_version = 2`), sequential `DbFirstSchemaInitializer`, `StdioUpstreamPolicy`, `StdioUpstreamClient`, `CompositeUpstreamProxyClient`, `StdioGatewayHost` (`muara --stdio [--profile <slug>]`), and `FakeStdioServer` (`90` tests).
5. **PR 5 (`feat/v0.2-rfc7591-dcr-and-dashboard-ui` — MERGED `0a9d746`):** Opt-in RFC 7591 `POST /oauth/register` DCR + dedicated `DcrRateLimiter` + atomic `BEGIN IMMEDIATE` quota + strict `ExpiresUtc` enforcement across OAuth & `/mcp`, `GET /admin/api/capabilities`, `AuditLogDto.TransportType`, Dashboard UI updates, SemVer bump `0.2.0` (`96` tests).
6. **`v0.2.1` (`feat/v0.2.1-tool-inspector-and-ui-polish` — MERGED `9b54a84`):** Read-only Tool Inspector (`GET /admin/api/upstreams/{idOrSlug}/tools` + redacted `16 KB` bounded JSON serializer + dialog), `OverviewDto.activeSessionsCount`, `oauth_clients_changed` SSE live sync, `ProfilesTab` full URLs, UI de-slop, `.github/workflows/release.yml` (`linux-x64`/`linux-arm64` + `SHA256SUMS.txt`), and native `systemd` VPS guide (`100` tests).
7. **`v0.2.2` (`fix/v0.2.2-oauth-redirect-cross-os-and-ghcr` — MERGED `8eb8aed`):** Chromium OAuth 2.1 `200 OK` HTML redirect trampoline (`form-action 'none'`; strict `GET` `form-action 'self'`), 10 verified AI Web + loopback `AllowedRedirectUriPatterns` defaults, quiet default EF Core SQL command logging, cross-OS release artifacts (`linux-x64`, `linux-arm64`, `osx-arm64`, `win-x64`), and independent multi-arch GHCR `docker-release` job (`103` tests).
8. **`v0.2.3` (`fix/v0.2.3-hardening-and-ux-polish` — MERGED `c5f9a51`):** Audit attribution (`CallToolWithMetadataAsync` / `ToolCallExecution`), `GET /mcp/{profile?}` SSE anti-buffering + `: ok\n\n` keepalive behind Cloudflare, `OwnedClientTransport` cleanup + bounded dispose, `McpSessionRegistry` `LastSeenUtc` + concurrent fan-out, delete-vs-discovery race guard, IPv6 `/64` rate-limit normalization + `TrustedProxyNetworks`, static `oauth_tokens` pruning, opt-in RAM-only `LiveAuditPayloadBuffer`, `DELETE`/`PUT` PAT & OAuth clients, `overview` `telemetry24h` + `upstreamStats24h`, CI NuGet vuln JSON fail-gate, enriched Dashboard + Confluence M gradient favicon + modular Svelte 5 split (`112` tests; zero DB migration, `PRAGMA user_version = 2`).
9. **`v0.3.0` (`feat/v0.3.0-settings-grants-and-audit-actors`):** DB-first migration `v3` (`003_v030_settings_and_audit_clients.sql`: `settings`, `oauth_clients.grant_types_json`, `audit_logs.client_id`/`actor_name`), lock-free `IGatewaySettingsProvider` + `GET/PUT/DELETE /admin/api/settings` (`14` allowlisted keys across live/sensitive/restart tiers + `16` read-only env posture keys), live health-probe wakeup & circuit-breaker/DCR rate-limit updates, OAuth `grant_types` enforcement (`400 unauthorized_client`), per-client/PAT Live Audit actor attribution & click-to-filter, fail-closed `AllowedStdioWorkingDirs`, SSE keepalive body-feature restore & `SemaphoreSlim` write gate, `docs/DESIGN.md` canon, 6th **Settings** tab (`120` tests; `PRAGMA user_version = 3`).
