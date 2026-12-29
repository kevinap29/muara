# Muara — Architecture Overview (`v0.1.0`)

**Muara** is a self-hosted, single-binary, zero-IdP MCP gateway built on `.NET 10` (`net10.0`) and DB-first SQLite WAL. It unifies 24/7 VPS upstreams and intermittent local upstreams behind one OAuth 2.1 entry point and Virtual Profiles (`/mcp`, `/mcp/{profile}`).

> Brand rule: strictly **Muara** (no `"MCP"` suffix in product names, UI headers, logos, or wordmarks).

## Solution Layout & Dependency Direction

Zero circular references are enforced across projects in `Muara.slnx`:

```text
src/Muara.Core      (LEAF — zero references to Proxy or Server)
  ^
src/Muara.Proxy     (references Muara.Core only)
  ^
src/Muara.Server    (PR 2 composition root: dual-port Kestrel, OAuth 2.1, Admin API, SSE, CLI)

tests/Muara.Tests   (xUnit unit & in-memory Kestrel Streamable HTTP integration tests)
frontend/           (PR 3: Svelte 5 Runes + Tailwind v4 + Vite 8 -> src/Muara.Server/wwwroot/)
db/migrations/      (DB-first idempotent SQLite schema: 001_init.sql)
```

### `src/Muara.Core` (Implemented — PR 1)
- **Primitives & Config:** `MuaraVersion`, `MuaraConstants`, `MuaraError`, `Result` / `Result<T>`, `MuaraOptions`, `MuaraOptionsBinder` (replace semantics + fail-closed `[]` arrays).
- **Security & Redaction:** `OutputRedactor` (`Bearer`, `mur_*`, `haspra_*`, `vlt_*`, `PRIVATE KEY`), `UpstreamUrlValidator` (SSRF policy), `AesGcmSecretVault` (`AES-256-GCM`, env master key or `/data/master.key` `0600`).
- **CQRS / VSA:** Custom `IMediator` (registered `Scoped`) + `ValidationBehavior` (`FluentValidation`), vertical slices under `Features/Upstreams/` and `Features/Profiles/` (diff-based profile upstream reconciliation).
- **Persistence (DB-First Strict):** `db/migrations/001_init.sql` embedded into `Muara.Core` and executed idempotently by `DbFirstSchemaInitializer` (`SqliteCacheMode.Default`, canonicalized `MuaraOptions.ResolveDataDirectory`). EF Core (`MuaraDbContext`) is strictly query/mapping only — FK and index metadata match `001_init.sql`; EF Core Code-First migrations and direct DB CLIs (`sqlite3`) are forbidden.
  - Tables (9): `upstreams`, `profiles`, `profile_upstreams`, `pats`, `oauth_clients`, `oauth_auth_codes`, `oauth_tokens`, `admin_sessions`, `audit_logs`.
  - Seed: `prof_default` (`slug = 'default'`, mapped to `/mcp`).
  - Pragmas via `SqlitePragmaConnectionInterceptor`: `busy_timeout = 5000`, `synchronous = NORMAL`, `foreign_keys = ON` (`journal_mode = WAL` set during initialization).

### `src/Muara.Proxy` (Implemented — PR 1)
- `UpstreamSessionPool`: Reusable Streamable HTTP `McpClient` sessions with `SocketsHttpHandler` (`AllowAutoRedirect = false`, `UseProxy = false`, DNS-rebinding `ConnectCallback` IP validation, disposal guard).
- `StreamableHttpUpstreamClient`: Bounded cursor pagination (`MaxDiscoveryPages = 50`, duplicate-cursor guard), separate discovery vs call timeout `CancellationTokenSource`s, lossless `CallToolResult` pass-through, and strict HTTP 404 session-reset retry (`ClientTransportClosedException` / `HttpRequestException`).
- `ToolCatalogMerger`: Lossless cloning of tool definitions (including `Execution` and `Icons`) + `none` / `prefix` / `auto` collision-only prefixing (`{slug}__{tool}`).
- `UpstreamCircuitBreaker`: Per-upstream health state machine (`unknown` -> `online` / `degraded` / `offline` / `paused`) with clean `Remove(slug)`.
- `ToolCatalogAggregator`: Virtual Profile catalog assembly, per-upstream singleflight refresh with monotonic generation guard, full metadata fingerprinting, graceful partial availability, health persistence, and `CatalogChanged` notification hook.
- `McpErrorResultBuilder`: Structured `CallToolResult { IsError = true }` payload (`errorCode`, `upstream`, `profile`, `message`, `retryable`) with zero raw `ex.Message` and zero-wire-impact `ConditionalWeakTable` tagging (`IsGatewayError`).

## Locked `v0.1.0` Structured Error Codes
- `UPSTREAM_OFFLINE`, `UPSTREAM_PAUSED`, `UPSTREAM_TIMEOUT`, `UPSTREAM_PROTOCOL_ERROR`
- `PROFILE_NOT_FOUND`, `PROFILE_SCOPE_MISMATCH` (auth layer `403`), `TOOL_NOT_FOUND`
- `VALIDATION_FAILED`, `CONFLICT`, `NOT_FOUND`, `SSRF_BLOCKED`, `SECRET_VAULT_ERROR`

## 3-PR `v0.1.0` Roadmap
1. **PR 1 (`feat/v0.1-core-proxy-profiles-and-vault`):** Repo scaffold, DB-first SQLite WAL (`001_init.sql`), leaf `Muara.Core`, `AesGcmSecretVault`, `Muara.Proxy`, and xUnit + in-memory Kestrel integration tests.
2. **PR 2 (`feat/v0.1-dual-port-oauth21-and-admin-api`):** `Muara.Server` dual-port Kestrel (`:8200` public MCP/OAuth/healthz vs `127.0.0.1:8201` Admin UI/API/SSE), static OAuth 2.1 clients + PKCE S256 + refresh rotation, flexible/pinned PATs, rate limiter/CSP/Origin guards, CLI (`serve`, `hash-passphrase`, `--version`).
3. **PR 3 (`feat/v0.1-operator-dashboard-and-docker-vps`):** Embedded Svelte 5 + Tailwind v4 + Vite 8 Operator Dashboard (5 tabs: Overview, Upstreams, Profiles, Auth & Connectors, Live Audit), non-root `deploy/Dockerfile` (`10001:10001`) + `docker-compose.yml`, and live VPS smoke test.
