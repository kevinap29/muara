# Muara — VPS Deployment Guide

This guide covers deploying **Muara** with Docker Compose on an Ubuntu Linux VPS using dual-port isolation (`:8200` public MCP/OAuth/healthz, `:8201` localhost-only Admin UI).

## 1. Build or Pull Image & Generate Owner Passphrase Hash

Pull the prebuilt multi-arch GHCR image (`linux/amd64` + `linux/arm64`), or build from source:

```bash
# Option A: Pull prebuilt multi-arch image from GHCR
# (`deploy/docker-compose.yml` uses local `build:` with `image: muara:0.3.0`, so either run via `docker run` or update `image:` and drop `build:`)
docker pull ghcr.io/kevinap29/muara:0.3.0

cd /opt/muara
cp deploy/.env.example deploy/.env
chmod 600 deploy/.env

# Option B: Build the container image from source (multi-stage, non-root UID 10001)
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

## 7. Native Linux VPS Deployment (No Docker, 2 GB RAM, systemd + cloudflared)

For low-memory Ubuntu VPS hosts (e.g., 2 GB RAM without Docker overhead), run the self-contained release binary directly under a hardened `systemd` unit behind an existing `cloudflared` tunnel.

### 7.1 Download & Verify Prebuilt Release

Pick `linux-x64` or `linux-arm64`, verify the checksum before extracting, and install into `/opt/muara`:

```bash
VERSION="v0.3.0"
ARCH="linux-x64" # or linux-arm64
BASE_URL="https://github.com/kevinap29/muara/releases/download/${VERSION}"

mkdir -p /tmp/muara-install && cd /tmp/muara-install
curl -fsSLO "${BASE_URL}/muara-${VERSION}-${ARCH}.tar.gz"
curl -fsSLO "${BASE_URL}/SHA256SUMS.txt"
grep -F "muara-${VERSION}-${ARCH}.tar.gz" SHA256SUMS.txt | sha256sum -c -

sudo mkdir -p /opt/muara
sudo tar -xzf "muara-${VERSION}-${ARCH}.tar.gz" -C /opt/muara
sudo chmod 0755 /opt/muara/Muara.Server
```

> **Desktop Prebuilt Binaries (`win-x64` & `osx-arm64`):** Releases also include `muara-${VERSION}-win-x64.zip` (Windows x64) and `muara-${VERSION}-osx-arm64.tar.gz` (Apple Silicon macOS). Verify against `SHA256SUMS.txt` before extracting; on macOS, clear the quarantine attribute on the unsigned binary before first run:
> ```bash
> xattr -d com.apple.quarantine Muara.Server
> ```

### 7.2 Dedicated User, State Directory & Environment

```bash
sudo useradd --system --home-dir /var/lib/muara --shell /usr/sbin/nologin muara
sudo install -d -o muara -g muara -m 0700 /var/lib/muara
sudo install -d -m 0755 /etc/muara

# Generate PBKDF2-SHA256 OwnerPassphraseHash interactively
/opt/muara/Muara.Server hash-passphrase
```

Create `/etc/muara/muara.env` (`0640`, owned by `root:muara`; set `AllowPrivateNetworkUpstreams=false` if you do not connect to loopback/private-network upstreams):

```ini
Muara__DataDirectory=/var/lib/muara
Muara__Security__OwnerPassphraseHash=<paste-pbkdf2-hash-here>
Muara__Security__AllowPrivateNetworkUpstreams=true
Muara__Security__AllowStdioUpstreams=false

Muara__Host__PublicBaseUrl=https://mcp.example.com
Muara__Host__PublicBindAddress=127.0.0.1
Muara__Host__PublicPort=8200
Muara__Host__AdminBindAddress=127.0.0.1
Muara__Host__AdminPort=8201
Muara__Host__TrustProxyHeaders=true
Muara__Host__TrustCloudflareHeaders=true
```

```bash
sudo chown root:muara /etc/muara/muara.env
sudo chmod 0640 /etc/muara/muara.env
```

*(Or `sudo chown muara:muara /etc/muara/muara.env && sudo chmod 0600 /etc/muara/muara.env`.)*

> **Upgrading from `v0.2.1`:** Default `AllowedRedirectUriPatterns` in `v0.2.2` already covers Gemini Web, Claude Web/Desktop, ChatGPT/Codex Web, and loopback, so you can remove manual `AllowedRedirectUriPatterns__*` overrides in `/etc/muara/muara.env`.

### 7.3 Hardened `systemd` Unit (`/etc/systemd/system/muara.service`)

```ini
[Unit]
Description=Muara Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=muara
Group=muara
WorkingDirectory=/opt/muara
EnvironmentFile=/etc/muara/muara.env
Environment=DOTNET_gcServer=0
Environment=DOTNET_EnableDiagnostics=0
ExecStart=/opt/muara/Muara.Server serve
Restart=on-failure
RestartSec=3

MemoryHigh=192M
MemoryMax=256M
LimitNOFILE=4096

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/muara
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now muara
sudo systemctl status muara
curl -fsS http://127.0.0.1:8200/healthz
```

### 7.4 `cloudflared` Ingress & Admin SSH Tunnel

Reuse your existing `/etc/cloudflared/config.yml` routing **only** `:8200` (never expose `:8201` publicly):

```yaml
ingress:
  - hostname: mcp.example.com
    service: http://127.0.0.1:8200
  - service: http_status:404
```

Access the Admin UI locally via SSH tunnel (`ssh -N -L 8201:127.0.0.1:8201 user@your-vps`) and open `http://127.0.0.1:8201/`.

### 7.5 Backing Up `/var/lib/muara`

`/var/lib/muara` holds `muara.db` (`muara.db-wal`, `muara.db-shm`) and `master.key`. Stop the service briefly and back up the full directory together:

```bash
sudo systemctl stop muara
sudo tar -czf "/root/muara-backup-$(date +%F).tar.gz" -C /var/lib/muara .
sudo systemctl start muara
```
