# Muara — Security Controls & Invariants (`v0.1.0`)

## 1. Outbound SSRF & Redirect Safety
- Only `http` and `https` schemes are accepted; URI userinfo (`user:pass@host`) and fragments are rejected.
- Permanently blocked targets (even when `Muara__Security__AllowPrivateNetworkUpstreams=true`):
  - `0.0.0.0/8`, `169.254.0.0/16` (link-local & cloud metadata), `224.0.0.0/4`, `240.0.0.0/4`
  - `::`, non-`::1` `::/96` (deprecated IPv4-compatible), `2002::/16` (6to4), `2001::/32` (Teredo), `fe80::/10`, `ff00::/8`
  - IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) are normalized with `MapToIPv4()`, and NAT64 (`64:ff9b::/96`) extracts its trailing IPv4 for recursive validation.
- Loopback and private ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `64:ff9b:1::/48`, `localhost`, `*.localhost`, `host.docker.internal` — trailing dots stripped) are blocked by default and require explicit `AllowPrivateNetworkUpstreams = true`.
- `UpstreamSessionPool` validates resolved DNS IP addresses inside `SocketsHttpHandler.ConnectCallback` (DNS-rebinding defense), disables automatic redirects (`AllowAutoRedirect = false`) so upstream `Authorization` headers cannot leak on `3xx` responses, and sets `UseProxy = false` so `HTTP_PROXY`/`HTTPS_PROXY` cannot bypass `ConnectCallback` validation.

## 2. Secret Vault (`AES-256-GCM`)
- Upstream bearer tokens and custom header values are encrypted at rest in SQLite (`encrypted_secret`, `secret_nonce`, `secret_tag`) using 256-bit keys, 12-byte random nonces, 16-byte authentication tags, and per-upstream AAD (`muara:upstream:{id}`).
- Plaintext buffers are cleared via `CryptographicOperations.ZeroMemory` in `finally` blocks, and plaintext secrets are never returned in DTOs (`HasSecret: bool` only).
- Updating an upstream's origin (`Scheme`/`Host`/`Port`), `AuthType`, or `AuthHeaderName` while a secret is stored fails closed (`VALIDATION_FAILED`) unless a new secret or `ClearSecret = true` is supplied (except switching to `auth_type = 'none'`).
- Master key source: `Muara__Security__MasterKey` env override or auto-generated `/data/master.key` written atomically with `FileStreamOptions.UnixCreateMode` (`0600` on Linux/Unix). `DecodeMasterKey` accepts strict 32-byte Base64 or 64-char hex only and fails fast on corrupt/invalid keys.
- Runtime secrets and local DB files (`/data/`, `*.db*`, `master.key`, `.env.*`) are gitignored.

## 3. Redaction & Safe Errors
- `IOutputRedactor` scrubs `Authorization: Bearer ...` (including JSON-quoted `"Authorization": "Bearer ..."`), bare `Bearer` tokens, `mur_*`, `haspra_*`, `vlt_*` token families, and PEM `PRIVATE KEY` blocks.
- Neither MCP `CallToolResult` error payloads nor upstream logs expose raw `ex.Message`. All gateway errors emit structured JSON (`errorCode`, `upstream`, `profile`, `message`, `retryable`) and are tagged internally via `ConditionalWeakTable` so upstream app-level errors cannot spoof gateway error codes.

## 4. Dual-Port Isolation & Zero-IdP Auth (PR 2)
- Public port `:8200`: serves `/mcp`, `/mcp/{profile}`, `/.well-known/*`, `/oauth/*`, `/healthz` only (hard `404` on `/dashboard` and `/admin/*`).
- Admin port `127.0.0.1:8201`: localhost-only Operator Dashboard, `/admin/api/*`, and SSE `/admin/api/events` protected by mandatory Admin Passphrase (`OwnerPassphraseHash`), `HttpOnly; SameSite=Strict` session cookies, CSRF nonce, `Host` allowlist, and `Sec-Fetch-Site` check.
- OAuth 2.1: static clients only in `v0.1.0`, PKCE `S256`, refresh-token family rotation, pre-SQLite IP rate limiting (`20 fails / 60s -> 429`), scoped `form-action` CSP, fail-closed `Origin` validation.

## 5. Secret Scanning & CI Hygiene
- Local pre-commit scan: `gitleaks protect --staged --redact` (and `gitleaks detect --source . --no-git --redact` for untracked files).
- Repository config lives in `.gitleaks.toml` (strict default rules, no blanket `tests/` allowlist). Synthetic test fixtures should use low-entropy assembled placeholders rather than bypassing secret rules.
- GitHub Actions CI (`.github/workflows/ci.yml`) enforces Release build (`TreatWarningsAsErrors=true`), xUnit tests, and `gitleaks` scanning on PRs and pushes.
