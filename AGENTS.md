# Muara — Repository Guidelines

## Brand & Identity
- **Product Name:** **Muara** (strictly no `"MCP"` suffix in product name, UI headers, logos, or wordmarks).
- **CLI & Tokens:** Binary `muara` (`Muara.Server` assembly in `v0.3.2`); token prefixes `mur_live_*`, `mur_at_*`, `mur_rt_*`, `mur_sec_*`, `mur_client_*`, `mur_code_*`, `mur_sess_*`.
- **Visual System:** Obsidian Zinc (`#09090B`), Surface Charcoal (`#18181B`), Electric Sky (`#0EA5E9`), Glacier Blue (`#38BDF8`), Zinc 100 (`#F4F4F5`); typography `Inter` + `JetBrains Mono`.

## Stack & Architecture (Locked)
- **Runtime:** `.NET 10` (`net10.0`, `global.json` pinned to `10.0.404`), `Nullable=enable`, `ImplicitUsings=enable`, `TreatWarningsAsErrors=true`, `ModelContextProtocol.AspNetCore 1.4.2`.
- **Pattern:** Vertical Slice Architecture (VSA) + custom CQRS `IMediator` + `IPipelineBehavior` + `FluentValidation` + typed `Result<T>` / `MuaraError` (no exception-as-control-flow).
- **MCP Proxy:** Low-level SDK handlers (`WithListToolsHandler` + `WithCallToolHandler`) serving Virtual Profiles (`/mcp` default and `/mcp/{profile}`), lossless JSON Schema 2020-12 / `outputSchema` / `StructuredContent` pass-through, transparent 404 session recovery, and graceful partial availability.
- **Persistence (DB-First Strict):** SQLite WAL initialized from sequential embedded `db/migrations/001_init.sql` + `002_v020_dcr_and_stdio.sql` + `003_v030_settings_and_audit_clients.sql` (`PRAGMA user_version = 3`) via `DbFirstSchemaInitializer` + `AddDbContextFactory<MuaraDbContext>` + `SqlitePragmaConnectionInterceptor` (`busy_timeout=5000; synchronous=NORMAL; foreign_keys=ON`).
  - **FORBIDDEN:** EF Core Code-First migrations (`dotnet ef migrations` / `database update`) and direct DB CLIs (`sqlite3`).

## Project Dependency Direction (Zero Circular References)
- `src/Muara.Core` — **Leaf project.** Zero references to `Muara.Proxy` or `Muara.Server`.
- `src/Muara.Proxy` — References `Muara.Core` only.
- `src/Muara.Server` — Composition root (`serve`/`--stdio`/`hash-passphrase`/`--version`, embedded Svelte 5 UI from `frontend/` via `MUARA001` guard).
- `tests/Muara.Tests` — xUnit suite (`133` tests covering Core, Proxy, Server, Embedded UI, DB v3, stdio, DCR, OAuth `grant_types`, live Settings, in-process restart + SIGTERM/rollback/bootId, bounded SSE resumability & periodic heartbeat, audit actors, Tool Inspector, RAM payload buffer, IPv6 `/64` rate-limit).

## Security Invariants
- **Dual-Port Isolation:** `:8200` public MCP/OAuth/healthz explicit allowlist only (incl. opt-in `POST /oauth/register` DCR, hard 404 on `/`, `/dashboard`, `/admin/*`); `127.0.0.1:8201` localhost-only Admin UI/API/SSE with mandatory Admin Passphrase login + CSRF. Set `Muara__Host__TrustProxyHeaders=true` behind HTTPS reverse proxies.
- **Secret Vault:** Upstream secrets encrypted at-rest in SQLite using `AES-256-GCM` (env master key override or auto-generated `/data/master.key` `0600`). Never return plaintext secrets after save.
- **Outbound SSRF & Redirect Safety:** Permanently block non-`http`/`https`, `169.254.0.0/16`, `fe80::/10`, and set `AllowAutoRedirect = false`. Loopback/private ranges require explicit `AllowPrivateNetworkUpstreams = true`.
- **Redaction & Errors:** Scrub `Bearer`, `mur_*`, `haspra_*`, `vlt_*`, and `PRIVATE KEY` via `IOutputRedactor`. Never expose raw `ex.Message` in HTTP/MCP/audit responses.
- **Windows AV/EDR Hygiene:** No hidden LOLBin launchers, no invasive cross-process P/Invoke, and populate PE metadata in `Directory.Build.props`.

## Build & Test Commands
```powershell
npm --prefix frontend run check; npm --prefix frontend run build
dotnet build Muara.slnx
dotnet test Muara.slnx --no-build
```

## Docs
- Architecture & roadmap: `docs/ARCHITECTURE.md`
- Design system & prototypes: `docs/DESIGN.md`
- Security controls & invariants: `docs/SECURITY.md`
- VPS Docker & Tunnel deployment: `docs/DEPLOYMENT.md`
