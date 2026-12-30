# Changelog

All notable changes to **Muara** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned (`v0.2.0`)
- RFC 7591 Dynamic Client Registration (`POST /oauth/register`, opt-in fail-closed with quotas, TTL, and RFC 8414 advertisement).
- `muara --stdio [--profile <slug>]` local gateway mode.
- Isolated `stdio` upstreams (`AllowStdioUpstreams` kill-switch, executable allowlist, `InheritEnvironmentVariables = false`, redacted stderr ring buffer).
- Operator Dashboard controls for `stdio` transport and dynamic OAuth clients.

## [0.1.0] - 2026-12-30

### Added
- **Core & Proxy (`#1` — `6c5d016`):**
  - `.NET 10` solution scaffold (`Muara.slnx`, `Directory.Build.props`, `global.json` `10.0.404`, `TreatWarningsAsErrors=true`, strict `.gitleaks.toml`).
  - DB-first SQLite WAL persistence (`db/migrations/001_init.sql`: 9 tables, 4 indexes, seeded `prof_default`) with EF Core mapping only.
  - Leaf `Muara.Core`: typed `Result<T>` / `MuaraError`, custom `IMediator` + `FluentValidation`, replace-semantics `MuaraOptionsBinder`, `OutputRedactor` (`Bearer`, `mur_*`, `haspra_*`, `vlt_*`, `PRIVATE KEY`), `UpstreamUrlValidator` (SSRF/NAT64/trailing-dot/opt-in private ranges), `AesGcmSecretVault` (`AES-256-GCM`, `/data/master.key` `0600`), and `Upstreams`/`Profiles` vertical slices.
  - `Muara.Proxy`: `UpstreamSessionPool` (`UseProxy = false`, `AllowAutoRedirect = false`, DNS-rebinding `ConnectCallback`), `StreamableHttpUpstreamClient` (bounded cursor pagination, HTTP 404 session recovery), lossless `ToolCatalogMerger` (JSON Schema 2020-12, `outputSchema`, `Annotations`, `Execution`, `Icons`, `Meta`), `UpstreamCircuitBreaker`, `ToolCatalogAggregator` (singleflight, generation guard, `CatalogChanged`), and `McpErrorResultBuilder` (`ConditionalWeakTable` anti-spoofing).
- **Server, Dual-Port Isolation & OAuth 2.1 (`#2` — `1e0148d`):**
  - `Muara.Server`: CLI (`serve`, `hash-passphrase` PBKDF2-HMAC-SHA256 `310_000` iterations exiting before DB/key access, `--version`), `1 MiB` request cap, `AddServerHeader = false`.
  - Dual-port isolation: public `:8200` explicit default-deny allowlist (`%2f`/`%5c` `404`) vs localhost-only `127.0.0.1:8201` (`Host` allowlist, `Sec-Fetch-Site`, `Origin`, `HttpOnly; SameSite=Strict` cookies, `X-Muara-CSRF`, hard `404` on `/mcp|/oauth|/.well-known`).
  - Single `app.MapMcp("/mcp/{profile?}")` (`Stateless = false`, `EnableLegacySse = false`, `IdleTimeout = 30m`, `MaxIdleSessionCount = 200`), `McpSessionRegistry` (cross-profile `Mcp-Session-Id` guard, idle eviction, non-blocking `ToolListChangedNotification`).
  - Zero-IdP OAuth 2.1: RFC 9728 + RFC 8414 metadata, `/oauth/authorize` (`Referrer-Policy: same-origin`, `Cache-Control: no-store`, scoped `form-action` CSP, pre-PBKDF2 `TryReserveAttempt`), `/oauth/token` (PKCE `S256`, dual-auth rejection, atomic auth-code consumption, refresh family revocation), `/oauth/revoke` (RFC 7009), and flexible/pinned `mur_live_*` PATs (`403 PROFILE_SCOPE_MISMATCH`).
  - Admin API, `.NET 10` SSE (`TypedResults.ServerSentEvents`, cap `32`/`8`, `20s` heartbeat, logout disconnect), `UpstreamHealthProbeService` (polling + hourly retention pruning), and SHA-pinned `.github/workflows/ci.yml`.
- **Embedded Operator Dashboard, Docker & CI (`#3` — `74c8458`):**
  - `frontend/` (Svelte `5.63.1` Runes, Tailwind CSS `4.3.5`, Vite `8.4.6` Rolldown, `@lucide/svelte` `1.96.0`, TypeScript `6.0.3`) compiled into 3 `.gitignored` embedded resources with MSBuild `VerifyEmbeddedAdminUi` (`MUARA001`).
  - 5 dashboard tabs (`Overview`, `Upstreams`, `Profiles`, `Auth & Connectors`, `Live Audit`), per-request CSPRNG CSP nonces, `private, max-age=300` asset serving, `<svelte:boundary>`, `{@attach}` `<dialog>`s, and `Object.create(null)` SSE `audit_entry` deduplication (`200` cap).
  - Non-root `10001:10001` multi-stage `deploy/Dockerfile` (`node:22-slim` -> `dotnet/sdk:10.0` -> `dotnet/aspnet:10.0`), hardened `deploy/docker-compose.yml` (`read_only`, `cap_drop: [ALL]`, `256m`), `deploy/.env.example`, `.dockerignore`, `docs/DEPLOYMENT.md`, and 4-job SHA-pinned CI (`build-admin-ui`, `build-and-test`, `docker-smoke`, `secret-scan`).
  - `75/75` passing xUnit tests (`Core`, `Proxy`, `Server`, `EmbeddedAdminUiTests`).
- **Docs, Licensing & Community Health:**
  - Added `README.md`, verbatim Apache License 2.0 `LICENSE` + `NOTICE`, `CHANGELOG.md`, root `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.github/FUNDING.yml`, `.github/dependabot.yml`, and Issue/PR templates.
