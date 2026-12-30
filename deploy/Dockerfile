# Stage 1: Build embedded Admin UI (glibc avoids @tailwindcss/oxide / Rolldown musl issues)
FROM node:22-slim AS frontend-build
WORKDIR /build/frontend

COPY frontend/package*.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run check && npm run build

# Stage 2: Restore & publish .NET 10 server
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS dotnet-build
WORKDIR /build

COPY global.json Directory.Build.props Muara.slnx ./
COPY src/Muara.Core/Muara.Core.csproj src/Muara.Core/
COPY src/Muara.Proxy/Muara.Proxy.csproj src/Muara.Proxy/
COPY src/Muara.Server/Muara.Server.csproj src/Muara.Server/
COPY tests/Muara.Tests/Muara.Tests.csproj tests/Muara.Tests/
COPY tests/Muara.Tests.FakeStdioServer/Muara.Tests.FakeStdioServer.csproj tests/Muara.Tests.FakeStdioServer/
RUN dotnet restore Muara.slnx

COPY db/ db/
COPY src/ src/
COPY --from=frontend-build /build/src/Muara.Server/wwwroot/ src/Muara.Server/wwwroot/

RUN dotnet publish src/Muara.Server/Muara.Server.csproj \
    -c Release \
    --no-restore \
    -o /app \
    /p:EnableSourceControlManagerQueries=false

# Stage 3: Minimal non-root runtime (includes ICU + libsqlite3)
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime

LABEL org.opencontainers.image.title="Muara" \
      org.opencontainers.image.description="Single-binary, zero-IdP self-hosted gateway with OAuth 2.1, dual-port isolation, and virtual profiles." \
      org.opencontainers.image.source="https://github.com/kevinap29/muara" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN groupadd --gid 10001 muara \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin muara \
    && install -d -m 0700 -o 10001 -g 10001 /data

WORKDIR /app
COPY --from=dotnet-build /app/ ./
RUN ln -s /app/Muara.Server /usr/local/bin/muara

ENV Muara__DataDirectory=/data \
    Muara__Host__PublicBindAddress=0.0.0.0 \
    Muara__Host__AdminBindAddress=0.0.0.0 \
    DOTNET_EnableDiagnostics=0 \
    DOTNET_gcServer=0

VOLUME ["/data"]
EXPOSE 8200 8201

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/${Muara__Host__PublicPort:-8200} && printf 'GET /healthz HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n' >&3 && grep -q 'HTTP/1.1 200' <&3"]

ENTRYPOINT ["/usr/local/bin/muara"]
CMD ["serve"]
