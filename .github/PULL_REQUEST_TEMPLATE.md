## Summary

Briefly describe what this PR changes and why.

## Type of Change

- [ ] Bug fix
- [ ] Feature
- [ ] Docs / community health / config
- [ ] CI / Docker / deployment
- [ ] Security hardening

## Verification Checklist

- [ ] `dotnet build Muara.slnx -c Release` and `dotnet test Muara.slnx -c Release --no-build` pass (when `.NET`, DB, or config files changed)
- [ ] `npm --prefix frontend run check` and `npm --prefix frontend run build` pass (when `frontend/` changed)
- [ ] `gitleaks protect --staged --config .gitleaks.toml --redact` reports no leaks
- [ ] DB-first invariant respected (no EF Core Code-First migrations, no direct DB CLIs like `sqlite3`)
- [ ] Dual-port isolation (`:8200` / `127.0.0.1:8201`), secret vault redaction, and SSRF policy preserved
- [ ] Brand rule respected (**Muara** only; no `"MCP"` suffix in product name, headers, logos, or wordmarks)
- [ ] Relevant documentation and `CHANGELOG.md` updated (if user-facing)
