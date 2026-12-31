using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Endpoints;
using Muara.Server.Security;
using Muara.Server.Services;
using Xunit;

namespace Muara.Tests;

public sealed class ToolInspectorAndSseTests : IAsyncLifetime
{
    private const string OwnerPassphrase = "muara-inspector-test-pass";
    private const string LoopbackCallback = "http://127.0.0.1:44234/cb";
    private static readonly string SyntheticSecret = "mur_" + "live_" + "inspectortesttoken9876";
    private static readonly string SyntheticBearerSuffix = "tok+" + "plus+" + "value123456";
    private static readonly string SyntheticKeyBegin = "-----BEGIN " + "PRIVATE KEY-----";
    private static readonly string SyntheticKeyEnd = "-----END " + "PRIVATE KEY-----";

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-inspector-tests-" + Guid.NewGuid().ToString("N")[..10]);

    private WebApplication _app = null!;
    private FakeMcpUpstreamHost _upstream = null!;
    private HttpClient _publicClient = null!;
    private HttpClient _adminClient = null!;
    private string _adminCookieHeader = string.Empty;
    private string _adminCsrfNonce = string.Empty;
    private string _upstreamId = string.Empty;
    private string _pausedUpstreamId = string.Empty;
    private string _offlineUpstreamId = string.Empty;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        var passphraseHash = PassphraseHasher.Hash(OwnerPassphrase);

        var smallSchema = JsonDocument.Parse("""
            {
              "type": "object",
              "properties": {
                "query": { "type": "string", "description": "Search query" }
              },
              "required": ["query"]
            }
            """).RootElement.Clone();

        var oversizedPadding = new string('x', ServerConstants.MaxToolSchemaBytes + 2048);
        var oversizedSchema = JsonDocument.Parse(
            JsonSerializer.Serialize(new
            {
                type = "object",
                properties = new
                {
                    payload = new
                    {
                        type = "string",
                        description = oversizedPadding
                    }
                }
            })).RootElement.Clone();

        var redactionSchema = JsonDocument.Parse(
            JsonSerializer.Serialize(new
            {
                type = "object",
                properties = new
                {
                    auth = new
                    {
                        type = "string",
                        description = "Use Bearer " + SyntheticBearerSuffix
                    },
                    keyStart = new
                    {
                        type = "string",
                        description = SyntheticKeyBegin
                    },
                    keyEnd = new
                    {
                        type = "string",
                        description = SyntheticKeyEnd
                    }
                }
            })).RootElement.Clone();

        _upstream = await FakeMcpUpstreamHost.StartAsync(
            serverName: "inspector-upstream",
            tools:
            [
                new Tool
                {
                    Name = "list-sections",
                    Description = $"Lists sections without leaking {SyntheticSecret}",
                    InputSchema = smallSchema,
                    Annotations = new ToolAnnotations { ReadOnlyHint = true }
                },
                new Tool
                {
                    Name = "redaction-json-safety",
                    Description = "Tool verifying leaf-level JSON redaction",
                    InputSchema = redactionSchema
                },
                new Tool
                {
                    Name = "huge-schema-tool",
                    Description = "Tool with oversized input schema",
                    InputSchema = oversizedSchema
                }
            ]);

        _app = MuaraHostBuilder.Build(
            args: [],
            configureOverride: opts =>
            {
                opts.DataDirectory = _tempDir;
                opts.Host.PublicBindAddress = "127.0.0.1";
                opts.Host.PublicPort = 0;
                opts.Host.AdminBindAddress = "127.0.0.1";
                opts.Host.AdminPort = 0;
                opts.Security.OwnerPassphraseHash = passphraseHash;
                opts.Security.AllowPrivateNetworkUpstreams = true;
                opts.Auth.EnableDynamicClientRegistration = true;
                opts.Auth.DcrRateLimitPerMinute = 10;
                opts.Auth.MaxDynamicOAuthClients = 10;
                opts.Proxy.CircuitBreakerFailureThreshold = 1;
                opts.Proxy.CircuitBreakerCooldownSeconds = 60;
                opts.Proxy.HealthProbeIntervalSeconds = 60;
            },
            enableEphemeralTestPorts: true,
            suppressDefaultLogging: true);

        await _app.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
        await _app.StartAsync();

        var boundPorts = _app.Services.GetRequiredService<BoundPortsState>();
        _publicClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{boundPorts.PublicPort}")
        };
        _adminClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{boundPorts.AdminPort}")
        };

        await using (var scope = _app.Services.CreateAsyncScope())
        {
            var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();

            var online = await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "inspector-http",
                DisplayName: "Inspector HTTP",
                Url: _upstream.McpUrl,
                Enabled: true,
                AuthType: MuaraConstants.AuthTypes.None,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
                DiscoveryTimeoutSec: 5,
                CallTimeoutSec: 10));
            Assert.True(online.IsSuccess);
            _upstreamId = online.Value!.Id;

            var paused = await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "paused-http",
                DisplayName: "Paused HTTP",
                Url: _upstream.McpUrl,
                Enabled: false,
                AuthType: MuaraConstants.AuthTypes.None,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
                DiscoveryTimeoutSec: 5,
                CallTimeoutSec: 10));
            Assert.True(paused.IsSuccess);
            _pausedUpstreamId = paused.Value!.Id;

            // Closed port guaranteed to fail fast without touching external network.
            var offline = await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "offline-http",
                DisplayName: "Offline HTTP",
                Url: "http://127.0.0.1:1/mcp",
                Enabled: true,
                AuthType: MuaraConstants.AuthTypes.None,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
                DiscoveryTimeoutSec: 2,
                CallTimeoutSec: 2));
            Assert.True(offline.IsSuccess);
            _offlineUpstreamId = offline.Value!.Id;
        }

        await _app.Services.GetRequiredService<IToolCatalogAggregator>().RefreshAllAsync();

        var loginResp = await _adminClient.PostAsJsonAsync("/admin/api/auth/login", new { passphrase = OwnerPassphrase });
        Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
        _adminCookieHeader = loginResp.Headers.GetValues("Set-Cookie").First().Split(';', 2)[0];
        var loginJson = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        _adminCsrfNonce = loginJson.GetProperty("csrfNonce").GetString()!;
    }

    public async Task DisposeAsync()
    {
        _publicClient.Dispose();
        _adminClient.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();
        await _upstream.DisposeAsync();

        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort temp cleanup.
        }
    }

    [Fact]
    public async Task TC01_GetUpstreamTools_ByIdAndSlug_ReturnsSnapshotAndOverviewMetadata()
    {
        foreach (var identifier in new[] { _upstreamId, "inspector-http" })
        {
            var resp = await SendAdminJsonAsync(HttpMethod.Get, $"/admin/api/upstreams/{identifier}/tools");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var raw = await resp.Content.ReadAsStringAsync();
            Assert.DoesNotContain(SyntheticSecret, raw, StringComparison.Ordinal);

            var payload = JsonSerializer.Deserialize<AdminEndpoints.UpstreamToolInspectorResponse>(
                raw,
                new JsonSerializerOptions(JsonSerializerDefaults.Web));
            Assert.NotNull(payload);
            Assert.Equal(_upstreamId, payload.UpstreamId);
            Assert.Equal("inspector-http", payload.Slug);
            Assert.Equal(MuaraConstants.HealthStates.Online, payload.HealthState);
            Assert.NotNull(payload.LastCheckedUtc);
            Assert.Equal(3, payload.Tools.Count);

            var listTool = Assert.Single(payload.Tools, t => t.Name == "list-sections");
            Assert.NotNull(listTool.Description);
            Assert.Contains("[REDACTED]", listTool.Description, StringComparison.Ordinal);
            Assert.False(listTool.InputSchemaTruncated);
            Assert.True(listTool.ReadOnlyHint);
            using var parsedSchema = JsonDocument.Parse(listTool.InputSchemaJson);
            Assert.Equal("object", parsedSchema.RootElement.GetProperty("type").GetString());

            var redactTool = Assert.Single(payload.Tools, t => t.Name == "redaction-json-safety");
            Assert.False(redactTool.InputSchemaTruncated);
            Assert.DoesNotContain(SyntheticBearerSuffix, redactTool.InputSchemaJson, StringComparison.Ordinal);
            Assert.DoesNotContain(SyntheticKeyBegin, redactTool.InputSchemaJson, StringComparison.Ordinal);
            using var redactedDoc = JsonDocument.Parse(redactTool.InputSchemaJson);
            var props = redactedDoc.RootElement.GetProperty("properties");
            Assert.Contains("Bearer [REDACTED]", props.GetProperty("auth").GetProperty("description").GetString(), StringComparison.Ordinal);
            Assert.Equal("[REDACTED]", props.GetProperty("keyStart").GetProperty("description").GetString());
            Assert.Equal(SyntheticKeyEnd, props.GetProperty("keyEnd").GetProperty("description").GetString());
        }

        // Verify overview exposes activeSessionsCount >= 0 and current Muara version.
        var overviewResp = await SendAdminJsonAsync(HttpMethod.Get, "/admin/api/overview");
        Assert.Equal(HttpStatusCode.OK, overviewResp.StatusCode);
        var overview = await overviewResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(MuaraVersion.Current, overview.GetProperty("version").GetString());
        Assert.True(overview.GetProperty("activeSessionsCount").GetInt32() >= 0);

        // Also initialize a PAT-authenticated MCP session and verify activeSessionsCount increments.
        var patResp = await SendAdminJsonAsync(HttpMethod.Post, "/admin/api/pats", new { name = "session-count-pat" });
        Assert.Equal(HttpStatusCode.Created, patResp.StatusCode);
        var patPlain = (await patResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("plaintextToken").GetString()!;

        using var initReq = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = JsonContent.Create(new
            {
                jsonrpc = "2.0",
                id = 1,
                method = "initialize",
                @params = new
                {
                    protocolVersion = "2025-03-26",
                    capabilities = new { },
                    clientInfo = new { name = "inspector-test-client", version = "1.0.0" }
                }
            })
        };
        initReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", patPlain);
        initReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        initReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        using var initResp = await _publicClient.SendAsync(initReq);
        Assert.Equal(HttpStatusCode.OK, initResp.StatusCode);

        var overviewAfter = await (await SendAdminJsonAsync(HttpMethod.Get, "/admin/api/overview"))
            .Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(overviewAfter.GetProperty("activeSessionsCount").GetInt32() >= 1);
    }

    [Fact]
    public async Task TC02_DcrRegistration_PublishesOAuthClientsChangedSseEventWithoutPayload()
    {
        using var sseCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var sseReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/events");
        sseReq.Headers.Add("Cookie", _adminCookieHeader);
        using var sseResp = await _adminClient.SendAsync(sseReq, HttpCompletionOption.ResponseHeadersRead, sseCts.Token);
        Assert.Equal(HttpStatusCode.OK, sseResp.StatusCode);

        using var reader = new StreamReader(await sseResp.Content.ReadAsStreamAsync(sseCts.Token));
        var connected = await ReadUntilEventAsync(reader, "connected", sseCts.Token);
        Assert.Contains("connected", connected, StringComparison.Ordinal);

        const string clientName = "DCR SSE Test App";
        var dcrResp = await _publicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = clientName,
            redirect_uris = new[] { LoopbackCallback },
            token_endpoint_auth_method = "client_secret_post"
        });
        Assert.Equal(HttpStatusCode.Created, dcrResp.StatusCode);
        var dcrJson = await dcrResp.Content.ReadFromJsonAsync<JsonElement>();
        var clientId = dcrJson.GetProperty("client_id").GetString()!;
        var clientSecret = dcrJson.GetProperty("client_secret").GetString()!;

        var sseEvent = await ReadUntilEventAsync(reader, "oauth_clients_changed", sseCts.Token);
        Assert.Contains("event: oauth_clients_changed", sseEvent, StringComparison.Ordinal);
        Assert.DoesNotContain(clientId, sseEvent, StringComparison.Ordinal);
        Assert.DoesNotContain(clientSecret, sseEvent, StringComparison.Ordinal);
        Assert.DoesNotContain(clientName, sseEvent, StringComparison.Ordinal);
        Assert.DoesNotContain(LoopbackCallback, sseEvent, StringComparison.Ordinal);

        var dataLine = sseEvent
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault(line => line.StartsWith("data:", StringComparison.Ordinal));
        Assert.NotNull(dataLine);
        using var payloadDoc = JsonDocument.Parse(dataLine["data:".Length..].Trim());
        Assert.Equal("oauth_clients_changed", payloadDoc.RootElement.GetProperty("eventType").GetString());
        Assert.Equal(JsonValueKind.Null, payloadDoc.RootElement.GetProperty("data").ValueKind);
    }

    [Fact]
    public async Task TC03_GetUpstreamTools_Enforces404NotFound_401Unauth_AndDualPortIsolation()
    {
        var missingResp = await SendAdminJsonAsync(HttpMethod.Get, "/admin/api/upstreams/missing-id/tools");
        Assert.Equal(HttpStatusCode.NotFound, missingResp.StatusCode);
        var missingJson = await missingResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(MuaraConstants.ErrorCodes.NotFound, missingJson.GetProperty("errorCode").GetString());

        var unauthResp = await _adminClient.GetAsync($"/admin/api/upstreams/{_upstreamId}/tools");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);

        var publicResp = await _publicClient.GetAsync("/admin/api/upstreams/x/tools");
        Assert.Equal(HttpStatusCode.NotFound, publicResp.StatusCode);
    }

    [Fact]
    public async Task TC04_OversizedSchemaTruncatesSafely_AndOfflineOrPausedReturnEmptyTools()
    {
        var onlineResp = await SendAdminJsonAsync(HttpMethod.Get, $"/admin/api/upstreams/{_upstreamId}/tools");
        Assert.Equal(HttpStatusCode.OK, onlineResp.StatusCode);
        var onlinePayload = await onlineResp.Content.ReadFromJsonAsync<AdminEndpoints.UpstreamToolInspectorResponse>(
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(onlinePayload);

        var hugeTool = Assert.Single(onlinePayload.Tools, t => t.Name == "huge-schema-tool");
        Assert.True(hugeTool.InputSchemaTruncated);
        Assert.Equal("{}", hugeTool.InputSchemaJson);
        Assert.Null(hugeTool.ReadOnlyHint);
        Assert.True(Encoding.UTF8.GetByteCount(hugeTool.InputSchemaJson) <= ServerConstants.MaxToolSchemaBytes);

        var pausedResp = await SendAdminJsonAsync(HttpMethod.Get, $"/admin/api/upstreams/{_pausedUpstreamId}/tools");
        Assert.Equal(HttpStatusCode.OK, pausedResp.StatusCode);
        var pausedPayload = await pausedResp.Content.ReadFromJsonAsync<AdminEndpoints.UpstreamToolInspectorResponse>(
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(pausedPayload);
        Assert.Equal(MuaraConstants.HealthStates.Paused, pausedPayload.HealthState);
        Assert.Empty(pausedPayload.Tools);

        var offlineResp = await SendAdminJsonAsync(HttpMethod.Get, $"/admin/api/upstreams/{_offlineUpstreamId}/tools");
        Assert.Equal(HttpStatusCode.OK, offlineResp.StatusCode);
        var offlinePayload = await offlineResp.Content.ReadFromJsonAsync<AdminEndpoints.UpstreamToolInspectorResponse>(
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(offlinePayload);
        Assert.Equal(MuaraConstants.HealthStates.Offline, offlinePayload.HealthState);
        Assert.Empty(offlinePayload.Tools);
    }

    private async Task<HttpResponseMessage> SendAdminJsonAsync(HttpMethod method, string path, object? payload = null)
    {
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Add("Cookie", _adminCookieHeader);
        if (DualPortIsolationMiddleware.IsMutatingMethod(method.Method))
        {
            req.Headers.Add(ServerConstants.CsrfHeaderName, _adminCsrfNonce);
        }

        if (payload is not null)
        {
            req.Content = JsonContent.Create(payload);
        }

        return await _adminClient.SendAsync(req);
    }

    private static async Task<string> ReadUntilEventAsync(StreamReader reader, string eventName, CancellationToken ct)
    {
        var currentBlock = new StringBuilder();
        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct);
            if (line is null)
            {
                break;
            }

            if (line.Length == 0)
            {
                var block = currentBlock.ToString();
                if (block.Contains($"event: {eventName}", StringComparison.Ordinal))
                {
                    return block;
                }

                currentBlock.Clear();
                continue;
            }

            currentBlock.AppendLine(line);
        }

        return currentBlock.ToString();
    }

    private sealed class FakeMcpUpstreamHost : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private bool _disposed;

        public string McpUrl { get; }

        private FakeMcpUpstreamHost(WebApplication app, string mcpUrl)
        {
            _app = app;
            McpUrl = mcpUrl;
        }

        public static async Task<FakeMcpUpstreamHost> StartAsync(string serverName, IReadOnlyList<Tool> tools)
        {
            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");

            builder.Services
                .AddMcpServer(opts =>
                {
                    opts.ServerInfo = new Implementation { Name = serverName, Version = "1.0.0" };
                })
                .WithHttpTransport()
                .WithListToolsHandler((_, _) => ValueTask.FromResult(new ListToolsResult { Tools = [.. tools] }));

            var app = builder.Build();
            app.MapMcp("/mcp");
            await app.StartAsync();

            var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
            return new FakeMcpUpstreamHost(app, $"{address}/mcp");
        }

        public async ValueTask DisposeAsync()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }
}
