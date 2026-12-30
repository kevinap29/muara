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

## 4. Dual-Port Isolation & Zero-IdP Auth (Implemented — PR 2)
- Public port `:8200`: explicit default-deny route allowlist serving `/mcp`, single-segment `/mcp/{profile}`, `/.well-known/*`, `/oauth/*`, and `/healthz` only (hard `404` on `/`, `/assets/*`, `/dashboard`, `/admin/*`, encoded `%2f`/`%5c`, and unknown paths).
- Admin port `127.0.0.1:8201`: localhost-only embedded Svelte 5 Operator Dashboard (`GET /` with per-request CSPRNG `script-src 'nonce-...'`, `style-src 'self'`, `font-src 'self'`, `Cache-Control: no-store`, zero external CDNs/`{@html}`/`innerHTML` in source, zero `crossorigin`; `GET /assets/{*path}` strict 2-file allowlist), `/admin/api/*`, and SSE `/admin/api/events` (cap `32` total / `8` per session) protected by mandatory Admin Passphrase (`OwnerPassphraseHash`, PBKDF2-HMAC-SHA256 `310_000` iterations, `SemaphoreSlim`-bounded concurrency), `HttpOnly; SameSite=Strict` session cookies (`mur_sess_*` hashed at rest), `X-Muara-CSRF` (`FixedTimeEquals`), `Host` allowlist, `Sec-Fetch-Site`, and fail-closed `Origin` checks. Hard `404` on `/mcp`, `/oauth/*`, and `/.well-known/*`.
- OAuth 2.1 & PATs: static clients only in `v0.1.0` (bootstrapped default public PKCE client starts fail-closed with `redirect_uris_json = []`; RFC 7591 DCR deferred to `v0.2.0`), mandatory PKCE `S256`, `mur_code_*` single-use atomic auth codes (`120s` TTL), RFC 6749 §2.3.1 dual-auth rejection, refresh-token family rotation with full-family revocation on reuse/race, RFC 7009 `/oauth/revoke` (no token oracle, Bearer/client-auth validated + rate-limited), pre-SQLite IP rate limiting (`20 fails / 60s -> 429`, `10_000` bucket cap, attempt reservation anti-TOCTOU), `Referrer-Policy: same-origin` + `Cache-Control: no-store` + scoped `form-action` CSP, and sanitized `WWW-Authenticate` `resource_metadata` header.
- Reverse Proxy & TLS-Terminating Tunnels: `CaptureDirectPeer` executes before conditional `UseForwardedHeaders` (`TrustProxyHeaders = true`, `.NET 10` `KnownIPNetworks`, loopback `KnownProxies`, `ForwardLimit = 2`); IPv4-mapped IPv6 addresses are normalized with `MapToIPv4()`; single valid `CF-Connecting-IP` is honored only on the public port when `TrustProxyHeaders && TrustCloudflareHeaders && DirectPeerIsLoopback`. Deployments terminating HTTPS externally (e.g., Cloudflare Tunnel) **must** set `Muara__Host__TrustProxyHeaders=true` and pass `X-Forwarded-Proto: https` so `Secure` cookies and scheme validation match the browser origin.

## 5. Secret Scanning & CI Hygiene
- Local pre-commit scan: `gitleaks protect --staged --redact` (and `gitleaks detect --source . --no-git --redact` for untracked files).
- Repository config lives in `.gitleaks.toml` (strict default rules, no blanket `tests/` allowlist). Synthetic test fixtures should use low-entropy assembled placeholders rather than bypassing secret rules.
- GitHub Actions CI (`.github/workflows/ci.yml`) pins all actions to full 40-char commit SHAs and enforces `build-admin-ui` (`npm ci/check/build/audit`), Release build (`TreatWarningsAsErrors=true`), xUnit tests, `dotnet list --vulnerable`, `docker-smoke` (`10001:10001` non-root + route isolation), and `gitleaks` scanning. Container runs non-root `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and `DOTNET_EnableDiagnostics=0`.
