# Changelog

All notable changes to **Muara** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2] - 2026-12-31

### Fixed
- **OAuth 2.1 Consent Multi-Hop Redirect in Chromium (`OAuthEndpoints.cs`):**
  - Replaced `302 Found` in `POST /oauth/authorize` (`approve` and `deny`) with a **`200 OK` zero-JS HTML redirect trampoline** (`<meta http-equiv="Refresh" content="0; URL=..." />` + fallback `<a href="..." rel="noreferrer">Continue</a>`, `HtmlEncoder.Default.Encode` once, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `form-action 'none'`), fixing Chromium blocking multi-hop redirects (such as Gemini Web's `oauth-redirect.googleusercontent.com` -> `gemini.google.com`) and preventing CSRF cookie consumption failures on retry.
  - Tightened `GET /oauth/authorize` CSP from `form-action 'self' <origin>` to strictly **`form-action 'self'`**.

### Changed
- **Verified AI Web Default Redirect Allowlist (`MuaraOptions.cs`):**
  - Out-of-the-box `AuthOptions.AllowedRedirectUriPatterns` now includes 10 tight exact/path-scoped presets: Gemini Web (`https://oauth-redirect.googleusercontent.com/r/*`, `/a/*`, `https://*.google.com/*`), Claude Web/Desktop (`https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback`), ChatGPT/Codex Web (`https://chatgpt.com/connector_platform_oauth_redirect`, `https://chatgpt.com/connector/oauth/*`), and RFC 8252 loopback (`127.0.0.1`, `localhost`, `[::1]`).
- **Quiet Default EF Core SQL Query Logging (`MuaraHostBuilder.cs`):**
  - Defaults `Microsoft.EntityFrameworkCore.Database.Command` to `Warning` when unset/whitespace (explicit env/CLI overrides still win), reducing `journald` noise on low-RAM VPS hosts.
- **Cross-OS Releases & Multi-Arch GHCR (`.github/workflows/release.yml`):**
  - Expanded binary releases to **`linux-x64`**, **`linux-arm64`**, **`osx-arm64`** (`.tar.gz`), and **`win-x64`** (`.zip` via deterministic Python `zipfile`), repeated `ci.yml`'s 3-file `wwwroot`/`0 crossorigin` check, and generated unified `SHA256SUMS.txt`.
  - Added independent **`docker-release`** job (`docker/setup-qemu-action` `v4.4.0` -> `setup-buildx-action` `v4.4.1` -> `login-action` `v4.8.0` -> `build-push-action` `v7.4.0`, all 40-char SHA-pinned) pushing `linux/amd64` + `linux/arm64` to `ghcr.io/kevinap29/muara:<version>` (and `:latest` on non-prerelease tags).
- Bumped SemVer from `0.2.1` to `0.2.2` across code, `frontend/package*.json`, `deploy/`, `bug_report.yml`, and docs (`103/103` passing xUnit tests).

## [0.2.1] - 2026-12-31

### Added
- **Tool Inspector & Live DCR Refresh:**
  - `GET /admin/api/upstreams/{idOrSlug}/tools` (admin-only `:8201`, `404` generic on miss) serving immutable `Array.AsReadOnly` cached tool snapshots via `IToolCatalogAggregator.GetUpstreamToolsSnapshot`, recursive `WriteRedactedJsonElement` (redacts leaf strings & property names pre-escaping so Base64 `+` and split PEM blocks stay valid JSON), and early-stop `16 KB` `BoundedUtf8Stream` truncation.
  - Read-only **Tool Inspector** `<dialog {@attach}>` opened by clicking the `TOOLS` count in `UpstreamsTab` (copyable name, `read-only` hint, collapsible formatted `inputSchema`, clean truncation banner without `<pre>{}</pre>`).
  - `OverviewDto.activeSessionsCount` sourced from `McpSessionRegistry.ActiveSessionCount`.
  - Zero-payload `oauth_clients_changed` SSE event fired immediately after DB commit on `POST /oauth/register` (`201 Created`) triggering a debounced (`500ms`) silent refresh of `OAuth Clients` in `AuthConnectorsTab`.
- **Automated Release Workflow & Native VPS Guide:**
  - `.github/workflows/release.yml` (SHA-pinned `checkout`/`setup-node`/`setup-dotnet`, `push: tags: ["v*"]`, tag-vs-`Directory.Build.props` guard, self-contained `linux-x64` & `linux-arm64` tarballs + `SHA256SUMS.txt` uploaded via built-in `gh` CLI).
  - Added Section 7 to `docs/DEPLOYMENT.md`: native Linux VPS (2 GB RAM, no Docker) hardened `systemd` unit (`DOTNET_gcServer=0`, `MemoryHigh=192M`, `MemoryMax=256M`) + `cloudflared` `:8200`-only ingress.
  - `100/100` passing Release xUnit tests.

### Changed
- **Operator-Grade UI Polish (`frontend/`):**
  - `OverviewTab`: consolidated 4 KPI cards + redundant health breakdown + 4 duplicate shortcut buttons into 1 horizontal status strip (`Tools`, `Upstreams`, `Profiles`, `Credentials`, `Sessions`) plus Runtime (`Private-net`/`DCR`/`stdio` flags) & Recent Activity (UTC hover tooltip).
  - `AppShell`: active sidebar nav uses neutral fill + `2px` left Electric Sky bar instead of 4-sided outline ring.
  - `ProfilesTab`: displays & copies full endpoint URL (`{publicBaseUrl}/mcp` / `/mcp/{slug}`) via `buildEndpointUrl`.
  - `AuthConnectorsTab`: de-pilled `OAuth Clients` rows (`1` status dot + inline mono metadata) with subtle DCR strip divider.
  - `LiveAuditTab`: removed duplicate labeled `Refresh` button, added icon-only reload + `Reset filters`, replaced footer copy with buffer cap readout.
  - Removed excessive `UPPERCASE tracking-wider` micro-labels across all dashboard tabs.
- Bumped SemVer from `0.2.0` to `0.2.1` across code, `frontend/package*.json`, `deploy/`, `bug_report.yml`, and docs (`DcrAndCapabilitiesTests` now asserts against `MuaraVersion.Current`).

## [0.2.0] - 2026-12-31

### Added
- **DB-First Migration `v2`, Isolated `stdio` Upstreams & `muara --stdio` CLI (`#13` — `606a15d`):**
  - `db/migrations/002_v020_dcr_and_stdio.sql` (`PRAGMA user_version = 2`): 13 additive columns across `upstreams`, `oauth_clients`, and `audit_logs` plus `ix_oauth_clients_dynamic_exp` (zero table rebuild). Sequential `PRAGMA user_version` runner in `DbFirstSchemaInitializer`.
  - `StdioUpstreamPolicy` (fail-closed `AllowStdioUpstreams = false`, expanded shell/LOLBin denylist peeling NTFS ADS/trailing dots/double extensions, bare ext `.exe`/`.com` only, `PATH` & `workingDir` symlink containment, env hijack denylist incl. `PYTHONPATH`, plain-vs-secret key overlap rejection), `AesGcmSecretVault.BuildUpstreamEnvSecretAad`, and symmetric secret-change guards in `UpstreamSlices`.
  - `StdioStderrRingBuffer` (`64` lines / `256` B UTF-8-safe, redacted), `StdioUpstreamClient` (`InheritEnvironmentVariables = false`, `GetDefaultEnvironmentVariables()`, `JsonException` eviction, race-free dispose), and `CompositeUpstreamProxyClient`.
  - `StdioGatewayHost` (`muara --stdio [--profile <slug>]`, zero Kestrel ports, no `OwnerPassphraseHash` required, `LogToStandardErrorThreshold = Trace`, least-privilege profile warm-up, `ToolListChangedNotification`, `actor_type = 'stdio_local'`), `McpToolAuditHelper`, and `AuditLogWriter.TransportType`.
  - `tests/Muara.Tests.FakeStdioServer` (zero-NuGet `net10.0` exe added to `Muara.slnx` and copied in `deploy/Dockerfile`).
- **RFC 7591 Dynamic Client Registration & Dashboard UI:**
  - `POST /oauth/register` on `:8200` (fail-closed `EnableDynamicClientRegistration = false` -> `403 DCR_DISABLED`, dedicated `DcrRateLimiter` counting `201` successes -> `429 DCR_QUOTA_EXCEEDED`, atomic SQLite `BEGIN IMMEDIATE` cap check, salted SHA-256 `client_ip_hash`, strict redirect URI/method/grant/scope validation, conditional `registration_endpoint` in RFC 8414 metadata).
  - Strict `ExpiresUtc` enforcement across `/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, and `/mcp` Bearer auth; dynamic client auth-method enforcement with `v0.1.0` static confidential compatibility; hourly expired dynamic client pruning; unauthenticated `DCR_DISABLED`/rate-limit hits logged at Debug (no SQLite audit flood).
  - `GET /admin/api/capabilities` and `AuditLogDto.TransportType` (DB + SSE `audit_entry`).
  - Operator Dashboard updates: `UpstreamsTab` (`bind:group` transport selector, keyed `{#each}` `Args`/`Env`/`Secret Env` editors, write-only secret hygiene, capabilities-unavailable notice), `AuthConnectorsTab` (DCR status card, `DCR`/`Static`/`legacy` badges, `Rotate Secret` preserved for migrated `v0.1.0` confidential clients, `--stdio` snippet builder), and `LiveAuditTab` (`HTTP`/`stdio` badge).
  - Startup bounds validation for `MaxDynamicOAuthClients`, `DynamicClientTtlDays`, and `DcrRateLimitPerMinute` in `MuaraHostBuilder`.
  - `96/96` passing xUnit tests (`ModelContextProtocol.AspNetCore` pinned at `1.4.2`).

### Changed
- Bumped SemVer from `0.1.0` to `0.2.0` across `Directory.Build.props`, `MuaraVersion.cs`, `frontend/package*.json`, `deploy/docker-compose.yml`, `deploy/.env.example`, and `.github/ISSUE_TEMPLATE/bug_report.yml`.
- Updated `actions/checkout` (`v7.0.1`) and `actions/setup-dotnet` (`v6.1.0`) SHA pins (`#9`), and scoped `.github/dependabot.yml` to minor/patch groups while ignoring pinned major baselines (`#12`).

### Security
- Added `PYTHONPATH` to `StdioUpstreamPolicy.BlockedEnvVarNames`.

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
