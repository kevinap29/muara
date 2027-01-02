# Changelog

All notable changes to **Muara** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.2] - 2027-01-02

### Added
- **MCP `GET /mcp` Periodic SSE Heartbeat & Bounded Resumability Store (`PublicMcpEndpoints.cs`, `BoundedSseEventStreamStore.cs`, `AuthRateLimiter.cs`, `MuaraHostBuilder.cs`):**
  - Upgraded `SseKeepaliveResponseBodyFeature` to implement `IAsyncDisposable`, emit periodic `20s` `: keepalive\n\n` SSE heartbeats linked strictly to `HttpContext.RequestAborted` and `IHostApplicationLifetime.ApplicationStopping`, serialize synchronous `KeepaliveStream` writes/flushes under `_writeGate`, and track borrowed/unflushed `KeepalivePipeWriter` bytes so heartbeats never interleave mid-frame.
  - Added `BoundedSseEventStreamStore` (`ISseEventStreamStore`) wired into `HttpServerTransportOptions.EventStreamStore` to support MCP `Last-Event-ID` resumability and priming events without `400` multiple-GET errors on Cloudflare/proxy idle drops, enforcing strict VPS 2 GB RAM caps (`128` streams, `64` events/stream, `64 KiB`/event, `15m` TTL, plus immediate cleanup on `DELETE /mcp`) alongside a dedicated `McpGetRateLimiter` (`60 req/min` per IPv6 `/64`).
- **Deterministic Restart Handshake (`DualPortIsolationMiddleware.cs`, `AdminEndpoints.cs`, `console.svelte.ts`):**
  - Added per-host `BoundPortsState.BootId`, exposed `bootId` on `GET /admin/api/overview` and `previousBootId` on `POST /admin/api/system/restart` (`202 Accepted`), and updated dashboard reconnect polling to require `overview.bootId !== previousBootId` (or observed disconnect) with a `30s` polling budget.

### Fixed
- **In-Process Host Reload Hardening (`Program.cs`, `MuaraServerRunner.cs`, `ServerRestartCoordinator.cs`, `AdminEndpoints.cs`, `MuaraHostBuilder.cs`):**
  - Registered OS-aware `PosixSignalRegistration` (`SIGTERM`/`SIGINT`/`SIGQUIT`) calling `MarkProcessShuttingDown()` so termination signals during the `250ms` restart flush window exit cleanly without booting a new host (`--stdio` unaffected).
  - Rolled back reserved restart slots via `ReleaseReservedRestart()` when `auditLogWriter.WriteAsync` is canceled or throws, preventing a permanently locked restart state.
  - Separated `409 CONFLICT` (in-flight restart / shutting down) from `429 RATE_LIMITED` (cooldown active with `Retry-After`), scheduled host stop via `Response.OnCompleted`, lowered `HostOptions.ShutdownTimeout` to `8s`, hooked `AdminEventBroadcaster.Dispose()` on `ApplicationStopping`, and added safe exception-type logging on exhausted bind-retry / dispose warnings.
- **`Security.MasterKey` Posture Hardening (`SettingsSlices.cs`):**
  - Required `FileInfo.Length > 0` and wrapped file inspection in `try/catch` (`IOException` / `UnauthorizedAccessException` / `SecurityException`) so 0-byte or unreadable `master.key` files report `"missing"` without returning HTTP `500` on `GET /admin/api/settings`.
- **Settings Dashboard Restart UX (`console.svelte.ts`, `SettingsTab.svelte`, `_prototypes/dashboard.html`):**
  - Aborted in-flight `restartAbort` in `ConsoleStore.dispose()`, surfaced `Retry-After` seconds on `429` restart errors, disabled all remaining interactive controls (bool switches, redirect pattern chips/inputs, `Discard`) while `systemRestarting` is active, guarded `Restart Muara` while unsaved changes exist, and synced `_prototypes/dashboard.html`.

### Changed
- Bumped SemVer from `0.3.1` to `0.3.2` across code, `frontend/package*.json`, `deploy/`, `bug_report.yml`, and docs (`133/133` passing Release xUnit tests, `0` leaks; no DB migration, `PRAGMA user_version = 3`).

## [0.3.1] - 2027-01-02

### Added
- **Cross-Platform In-Process Host Reload & "Restart Muara" Action (`MuaraServerRunner.cs`, `ServerRestartCoordinator.cs`, `AdminEndpoints.cs`, `SettingsTab.svelte`):**
  - Wrapped `serve` mode in an in-process `WebApplication` reload loop (`--stdio` and CLI subcommands unaffected) with zero child-process spawning and bounded TCP re-bind retries (`5 x 250ms` on `AddressInUseException` / `SocketError.AddressAlreadyInUse`) for safe socket release across Linux `systemd`, non-root/read-only Docker, Windows, and macOS.
  - Added `POST /admin/api/system/restart` strictly on `:8201` (hard `404` on `:8200`) requiring Admin session cookie + `X-Muara-CSRF`, recording an `admin` audit row (`tool_name = "system.restart"`), enforcing a cross-restart `10s` cooldown (`429 RATE_LIMITED` + `Retry-After`), returning `202 Accepted` (`{ status: "restarting", restartAfterMs }`), closing active Admin SSE streams promptly via `ApplicationStopping`, and booting a fresh host that applies saved `Proxy.SessionIdleMinutes` and `Proxy.MaxIdleSessionCount` values.
  - Replaced the static `pendingRestart` pill in `SettingsTab.svelte` with a **Restart Muara** button -> native `<dialog {@attach}>` confirmation modal -> `POST /admin/api/system/restart` -> automatic `/admin/api/overview` reconnect polling and settings/SSE refresh.

### Fixed
- **Accurate `Security.MasterKey` Posture Readout (`SettingsSlices.cs`, `SettingsTab.svelte`):**
  - Distinguishes `"configured (env)"` (`source: "env"`), `"configured (file)"` (`source: "file"`, emerald status when auto-generated `master.key` exists under `MuaraOptions.ResolveDataDirectory`), and `"missing"` (`source: "default"`) without ever exposing key bytes.
- **`SettingsTab` Reset Alignment (`SettingsTab.svelte`):**
  - Top-aligned the control + `Reset` wrapper (`sm:items-start`) on tall `string_array` rows (`Auth.AllowedRedirectUriPatterns`) so `Reset` aligns cleanly with the top of the chip editor.
- **Per-Host Uptime Accuracy (`DualPortIsolationMiddleware.cs`, `AdminEndpoints.cs`):**
  - Tracked `BoundPortsState.StartedUtc` per host instance so `OverviewDto.uptimeSeconds` accurately reflects uptime after an in-process host reload.

### Changed
- Bumped SemVer from `0.3.0` to `0.3.1` across code, `frontend/package*.json`, `deploy/`, `bug_report.yml`, and docs (`125/125` passing Release xUnit tests, `0` leaks; no DB migration, `PRAGMA user_version = 3`).

## [0.3.0] - 2027-01-02

### Added
- **DB-First Migration `v3` (`db/migrations/003_v030_settings_and_audit_clients.sql`, `PRAGMA user_version = 3`):**
  - Additive, zero-rebuild SQLite migration adding `settings (key, value_json, updated_utc)`, `oauth_clients.grant_types_json` (`NOT NULL DEFAULT '["authorization_code","refresh_token"]'`), `audit_logs.client_id`, `audit_logs.actor_name`, and partial index `ix_audit_logs_client_ts`.
- **Live-Apply Runtime Settings (`GatewaySettings.cs`, `GatewaySettingsProvider.cs`, `SettingsSlices.cs`, `AdminEndpoints.cs`):**
  - Lock-free `IGatewaySettingsProvider` (`Volatile.Read`/`Volatile.Write`, serialized reload gate, corrupt-row fallback without raw `ex.Message`) with `Default -> .env -> SQLite` precedence across `14` allowlisted keys (`7` safe live-apply, `5` sensitive live-apply requiring `confirmSensitive: true` + audit log, `2` restart-required `Proxy.SessionIdleMinutes` & `Proxy.MaxIdleSessionCount` synced to `HttpServerTransportOptions` and `McpSessionRegistry` at boot).
  - Strictly `:8201` + CSRF endpoints `GET /admin/api/settings`, `PUT /admin/api/settings` (atomic single-tx batch, duplicate trimmed key rejection, hard-reject on `Host.*`/`Security.*`), and `DELETE /admin/api/settings?key={key}` emitting `settings.update`/`settings.reset` audit rows and zero-payload SSE `"settings_changed"`, plus `readOnlySecurity` posture readout (`MasterKey`/`OwnerPassphraseHash` presence-only `"configured"`/`"missing"`).
  - Refactored `UpstreamCircuitBreaker`, `UpstreamHealthProbeService` (immediate linked-CTS wakeup on interval shrink), `DcrRateLimiter` (live `Func<int>` limit without wiping IPv6 `/64` buckets), `StdioUpstreamClient`, `UpstreamSessionPool`, `OAuthEndpoints`, `OAuthClientSlices`, `AdminSessionSlices`, and `HandleGetCapabilities` to consume live snapshots.
- **Per-Client OAuth `grant_types` Enforcement (`OAuthEndpoints.cs`, `OAuthClientSlices.cs`):**
  - Persists validated `grant_types` on DCR and Admin CRUD (`OAuthClientDto.grantTypes`), omits/skips persisting `refresh_token` when a client only permits `authorization_code`, rejects disallowed `grant_type=refresh_token` exchanges with HTTP `400 {"error":"unauthorized_client"}` + audit `deny`, and fails closed to `["authorization_code"]` on corrupt DB JSON.
- **Audit Log Actor Attribution (`PublicMcpEndpoints.cs`, `AuditLogWriter.cs`, `AuditSlices.cs`, `StdioGatewayHost.cs`):**
  - Captures redacted `client_id` (OAuth `client_id` or PAT `id`) and `actor_name` snapshot (`<= 128` chars, survives client/PAT deletion; `"stdio"` for local stdio) on SQLite rows and SSE `"audit_entry"`, plus escaped `LIKE` `?search=` query support on `GET /admin/api/audit`.
- **Dashboard 6th Tab (`SettingsTab.svelte`) & Design System Canon (`docs/DESIGN.md`):**
  - Added `Settings` tab (`#settings`, 5 dynamic sections, sticky dirty-save bar, `pendingRestart` banner, `<dialog {@attach}>` sensitive confirm modal, per-key `Reset` for `source === 'db'`, live SSE `settings_changed` sync), inline `grantTypes` chips & checkboxes on `OAuthClientsSection`, clickable actor filter pills & combined search on `LiveAuditTab`, and `docs/DESIGN.md` single source of truth for Obsidian Zinc dark-only UI and `_prototypes/dashboard.html`.

### Changed & Fixed
- **Fail-Closed `AllowedStdioWorkingDirs` (`StdioUpstreamPolicy.cs`):** Rejects non-empty `workingDir` when `Muara__Security__AllowedStdioWorkingDirs` is empty (`INVALID_WORKING_DIRECTORY`).
- **Hardening Carry-Overs (`PublicMcpEndpoints.cs`, `LiveAuditPayloadBuffer.cs`, `AdminEndpoints.cs`):** Serialized `SseKeepaliveResponseBodyFeature` async writes/flushes with `SemaphoreSlim(1, 1)` + post-dispose guard and restored original `IHttpResponseBodyFeature` in `finally`; replaced bare `catch` blocks in `LiveAuditPayloadBuffer` with safe `ex.GetType().Name` debug logs; replaced unbounded `.ToListAsync()` on `Pats`/`OAuthClients` inside `HandleGetOverviewAsync` with SQL `CountAsync` + bounded paged expiry checks.
- Bumped SemVer from `0.2.3` to `0.3.0` across code, `frontend/package*.json`, `deploy/`, `bug_report.yml`, and docs (`120/120` passing Release xUnit tests, `0` leaks; `ModelContextProtocol.AspNetCore 1.4.2` & `typescript ^6.0.3` pinned).

## [0.2.3] - 2027-01-01

### Fixed
- **Audit Attribution on All Tool Calls (`ToolCatalogAggregator.cs`, `McpToolAuditHelper.cs`):**
  - Added `ToolCallExecution(Result, UpstreamSlug, TransportType)` via `IToolCatalogAggregator.CallToolWithMetadataAsync` (keeping `CallToolAsync` backward-compatible), fixing `—` in `Live Audit`, broken `Upstream` filter, missing `HTTP`/`stdio` badge, and generic `oauth` labels in `Overview -> Recent Activity` while removing the redundant per-call `TryResolveTransportTypeAsync` DB query.
- **`GET /mcp/{profile?}` SSE Anti-Buffering Behind Cloudflare (`PublicMcpEndpoints.cs`):**
  - Added `X-Accel-Buffering: no`, `Cache-Control: no-cache, no-transform`, `IHttpResponseBodyFeature.DisableBuffering()`, and `SseKeepaliveResponseBodyFeature` emitting `: ok\n\n` strictly after `MapMcp` commits `200 text/event-stream` (`400`/`404` and `POST` untouched), unblocking native `serverUrl` clients such as Antigravity Desktop through Cloudflare Tunnel.
- **Subprocess Cleanup & Bounded Shutdown (`StdioUpstreamClient.cs`, `UpstreamSessionPool.cs`):**
  - Wrapped `StdioClientTransport` (which does not implement `IAsyncDisposable`) in `OwnedClientTransport` so failed/timed-out `McpClient.CreateAsync` handshakes dispose the connected subprocess transport cleanly, added bounded `WaitAsync` (`1..10s`) on `DisposeAsync`, and disposed acquired `SemaphoreSlim` gates.
- **Session Lifecycle & Delete-vs-Discovery Race (`McpSessionRegistry.cs`, `ToolCatalogAggregator.cs`):**
  - Refreshed `LastSeenUtc` inside `ValidateSessionProfile` on profile match, switched `SendToolListChangedAsync` to concurrent `Task.WhenAll` with a `5s` per-session timeout, extracted shared `ServerConstants.DefaultSessionIdleTimeout` (`30m`) / `DefaultMaxIdleSessionCount` (`200`), and re-verified DB existence + generation inside `_refreshGates` before updating `_discoveredTools`.
- **OAuth & Retention Hardening (`OAuthEndpoints.cs`, `UpstreamHealthProbeService.cs`, `Program.cs`):**
  - Checked `RecordFailureAndCheckLimit` on all `/oauth/token` failure branches (`429` + `Retry-After` on threshold crossing), validated optional `scope` in `GET /oauth/authorize` (`400 invalid_scope`), pruned expired/revoked static `oauth_tokens` past 1-day retention, and removed duplicate startup `RefreshAllAsync()`.

### Added
- **Opt-In RAM-Only Live Payload Inspector (`LiveAuditPayloadBuffer.cs`, `RedactedJsonSerializer.cs`):**
  - Defaults `OFF` on every boot (`GET/POST/DELETE /admin/api/audit/capture`, `GET /admin/api/audit/{requestId}/payload`, strictly `:8201` Admin port + CSRF, `SecurityOptions.AllowLivePayloadCapture` kill-switch, auto-expire `1..15m`, max `64` entries / `4 KB` redacted `argsJson` & `resultJson` via shared `RedactedJsonSerializer`, zero SQLite writes).
- **Credential Management (`PatSlices.cs`, `OAuthClientSlices.cs`, `AdminEndpoints.cs`):**
  - Added `DELETE /admin/api/pats/{id}` and `DELETE /admin/api/oauth-clients/{clientId}` (`409 CONFLICT` on active records; `204` on revoked/expired) plus `PUT /admin/api/oauth-clients/{clientId}` (`1..20` validated redirect URIs on non-revoked static clients).
- **Overview Telemetry, Hints, Proxy Networks & CI Fail-Gate:**
  - Extended `GET /admin/api/overview` with `unconfiguredOAuthClientsCount`, `expiringCredentialsCount`, `telemetry24h` (bounded `5_000`-row 24h scan), and `upstreamStats24h`; redacted `tool.Name` and added `destructiveHint`/`openWorldHint` on Tool Inspector; mapped admin-only `GET /favicon.ico` (`204`); added `HostOptions.TrustedProxyNetworks` (`System.Net.IPNetwork` / `KnownIPNetworks`), IPv6 `/64` rate-limit normalization, and single-pass lock-preserving eviction in `AuthRateLimiter`.
  - Updated `.github/workflows/ci.yml` NuGet vulnerability check to parse `--format json` and fail on top-level/transitive advisories or error `problems`.

### Changed
- **Operator Dashboard `v0.2.3` (`frontend/`):**
  - Upgraded `BrandLogo.svelte` & inline percent-encoded SVG favicon to the 3-ribbon gradient Confluence M emblem (`#38BDF8 -> #0EA5E9 -> #0284C7`); added subtle atmospheric Obsidian dot-grid/glow on `LoginView` and `Overview`.
  - Enriched `OverviewTab` (5-cell status strip with singularization, conditional amber alerts + `Configure` jump, 24h telemetry + SVG proportion bar, Runtime quick copy `/mcp`, Recent Activity with real upstream slugs, Upstream Health table); unified `Pause`/`Play` icon buttons (`UpstreamsTab`); single `default` badge + 6-chip cap `+N more` (`ProfilesTab`); `Delete`/`Edit`/`Unconfigured`/`Active only` (default `false`) + `Antigravity` `serverUrl` snippet preset (`AuthConnectorsTab`); `Pause stream` + Payload Capture drawer + `requestId` copy (`LiveAuditTab`); `Refresh Upstreams` header; restored `:focus-visible`, `#8e8e98` `ink-dim`, Firefox `scrollbar-color`, `location.hash` sync, `es.onerror` session probe, `console.error` in `<svelte:boundary>`, and mobile drawer `role="dialog"` + `Escape`.
  - Extracted `dialog.ts`, `ToolInspectorDialog.svelte`, `UpstreamFormDialog.svelte`, `PatSection.svelte`, `OAuthClientsSection.svelte`, and `SnippetBuilder.svelte` (`17/17` components `svelte-autofixer` `0 issues`).
- Bumped SemVer from `0.2.2` to `0.2.3` across code, `frontend/package*.json`, `deploy/`, `bug_report.yml`, and docs (`112/112` passing Release xUnit tests, `0` leaks).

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
