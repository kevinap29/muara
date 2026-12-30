# Muara — VPS Deployment Guide

This guide covers deploying **Muara** with Docker Compose on an Ubuntu Linux VPS using dual-port isolation (`:8200` public MCP/OAuth/healthz, `:8201` localhost-only Admin UI).

## 1. Build Image & Generate Owner Passphrase Hash

```bash
cd /opt/muara
cp deploy/.env.example deploy/.env
chmod 600 deploy/.env

# Build the container image (multi-stage, non-root UID 10001)
docker compose -f deploy/docker-compose.yml build

# Generate PBKDF2-SHA256 OwnerPassphraseHash interactively (or via `run --rm --no-deps -T` when piping stdin)
docker compose -f deploy/docker-compose.yml run --rm --no-deps -T muara hash-passphrase
```

Paste the resulting hash into `deploy/.env` under `Muara__Security__OwnerPassphraseHash=`, and set `Muara__Host__PublicBaseUrl=https://your-mcp-domain.example.com`.

## 2. Networking: Compose Bridge vs. `network_mode: host` (Vaultra Pairing)

- **Default (`bridge` mode in `deploy/docker-compose.yml`):**
  - Container binds `0.0.0.0:8200` and `0.0.0.0:8201`, while Docker publishes strictly to host loopback (`127.0.0.1:8200:8200`, `127.0.0.1:8201:8201`).
  - `extra_hosts` maps `host.docker.internal:host-gateway` so co-located host services (such as **Vaultra**) are reachable at `http://host.docker.internal:8101/mcp`.
- **Optional (`network_mode: host`):**
  - Recommended if you want `127.0.0.1:8101/mcp` directly without `host.docker.internal`, or when `cloudflared` runs on host loopback with `TrustCloudflareHeaders=true`.
  - In `deploy/docker-compose.yml`, comment out `ports:` and `extra_hosts:`, uncomment `network_mode: host`, and set `Muara__Host__AdminBindAddress=127.0.0.1` in `deploy/.env`.

## 3. Upstream Pairing Notes (Vaultra & Haspra Tunnel)

- Set `Muara__Security__AllowPrivateNetworkUpstreams=true` in `deploy/.env` when registering loopback/private-network upstreams (`127.0.0.1`, `host.docker.internal`, Tailscale/WireGuard IPs).
- For **Haspra** or long-running bridged tool calls, increase the per-upstream **Call Timeout** in the Admin UI (e.g., `180` seconds; maximum `600` seconds).

## 4. Cloudflare Tunnel & Reverse Proxy (`:8200`)

Expose **only** port `:8200` through Cloudflare Tunnel (`cloudflared`) or Caddy/Nginx:

```yaml
# Example cloudflared ingress (/etc/cloudflared/config.yml)
ingress:
  - hostname: mcp.example.com
    service: http://127.0.0.1:8200
  - service: http_status:404
```

- Set `Muara__Host__TrustProxyHeaders=true` when behind an HTTPS reverse proxy or tunnel sending `X-Forwarded-Proto: https` (required for OAuth 2.1 HTTPS discovery metadata).
- Set `Muara__Host__TrustCloudflareHeaders=true` **only** when `cloudflared` connects over host loopback (`network_mode: host`) so `CF-Connecting-IP` is accepted strictly from direct loopback peers.
- Never expose `:8201` on `cloudflared` or a public reverse proxy.

## 5. Operator Access via SSH Tunnel (`:8201`)

Forward the Admin UI port over SSH from your workstation:

```bash
ssh -N -L 8201:127.0.0.1:8201 user@your-vps
```

Then open `http://127.0.0.1:8201/` locally and sign in with your owner passphrase.

## 6. Start, Smoke Verify & Backups

```bash
docker compose -f deploy/docker-compose.yml up -d

# Health & dual-port isolation smoke checks
curl -fsS http://127.0.0.1:8200/healthz
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8200/           # Expect 404
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8201/           # Expect 200
```

### Backing Up `/data`

The `/data` volume stores both `muara.db` (SQLite WAL) and `master.key` (AES-256-GCM key used to encrypt upstream secrets, unless `Muara__Security__MasterKey` is set in `.env`). Back up **both** together:

```bash
docker compose -f deploy/docker-compose.yml stop muara
docker run --rm -v deploy_muara_data:/data:ro -v "$(pwd)/backups:/backup" alpine:3.21 \
  tar -czf "/backup/muara-data-$(date +%F).tar.gz" -C /data .
docker compose -f deploy/docker-compose.yml start muara
```
