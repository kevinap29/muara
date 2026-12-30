# Contributing to Muara

Thank you for contributing to **Muara**. Please follow these guidelines so pull requests stay safe, focused, and easy to review.

## Brand & Naming Rule
- The product name is strictly **Muara** (do **not** add an `"MCP"` suffix in product headers, UI titles, logos, or wordmarks).

## Prerequisites
- **.NET SDK `10.0.x`** (`global.json` targets `10.0.404`, `rollForward: latestFeature`)
- **Node.js `22 LTS`** (for `frontend/`)
- **gitleaks** (recommended for local pre-commit secret checks)

## Build & Test Commands

```powershell
# Frontend (Svelte 5 + Tailwind CSS v4 + Vite 8)
npm --prefix frontend ci
npm --prefix frontend run check
npm --prefix frontend run build

# Backend & tests (Release, TreatWarningsAsErrors=true)
dotnet build Muara.slnx -c Release
dotnet test Muara.slnx -c Release --no-build

# Secret scan before opening a PR
gitleaks protect --staged --config .gitleaks.toml --redact
```

> Note: `Muara.Server` fails fast with `MUARA001` if `frontend` has not been built into `src/Muara.Server/wwwroot/`.

## Architecture & Security Rules
- **Project direction (zero circular refs):** `Muara.Core` (leaf) <- `Muara.Proxy` <- `Muara.Server`.
- **DB-First strict:** Add idempotent SQL scripts under `db/migrations/` and keep `MuaraDbContext` in parity. Do **not** add EF Core Code-First migrations (`dotnet ef migrations` / `database update`) or shell out to direct DB CLIs (`sqlite3`).
- **Typed errors & redaction:** Use `Result<T>` / `MuaraError` (no raw `ex.Message` leaked in HTTP/MCP/audit responses) and scrub secrets via `IOutputRedactor`.
- **Frontend invariants:** Strict Svelte 5 Runes only; zero `{@html}`, `innerHTML`, static `style=`, `crossorigin`, or external CDN URLs.
- **No committed secrets or local state:** Never commit `/data/`, `*.db*`, `master.key`, `.env`, or real credentials. Use low-entropy synthetic fixtures in tests.

## Pull Requests
1. Branch from `main` using a descriptive prefix (`feat/...`, `fix/...`, `docs/...`, `chore/...`).
2. Keep changes focused and include xUnit tests for backend/security changes.
3. Ensure all 4 CI jobs (`build-admin-ui`, `build-and-test`, `docker-smoke`, `secret-scan`) pass.

## Versioning & Release Checklist

Muara follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`MAJOR.MINOR.PATCH`). When preparing a release, verify and update all version references together:

- `Directory.Build.props` (`<Version>`)
- `src/Muara.Core/Common/MuaraVersion.cs` (`FallbackVersion`)
- `frontend/package.json` and `frontend/package-lock.json`
- `deploy/docker-compose.yml` (`image: muara:<ver>`) and `deploy/.env.example`
- `CHANGELOG.md` (move items from `[Unreleased]` to `[<ver>] - YYYY-MM-DD`)
- `README.md`, `AGENTS.md`, `docs/ARCHITECTURE.md`, and `docs/SECURITY.md` (when version notes apply)

Release tags (`v*`) are protected against deletion and force-pushes; create annotated tags from `main` only after CI is green.
