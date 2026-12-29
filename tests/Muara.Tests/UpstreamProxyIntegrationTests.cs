using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Features.Profiles;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Proxy;
using Xunit;

namespace Muara.Tests;

[CollectionDefinition("EnvVarMutation", DisableParallelization = true)]
public sealed class EnvVarMutationCollection;

[Collection("EnvVarMutation")]
public sealed class UpstreamProxyIntegrationTests : IAsyncLifetime
{
    private const string VaultraToken = "test-bearer-" + "vaultra-alpha";
    private const string HaspraToken = "test-bearer-" + "haspra-alpha";

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-proxy-tests-" + Guid.NewGuid().ToString("N")[..10]);

    private ServiceProvider _sp = null!;
    private FakeMcpUpstreamHost _vaultraHost = null!;
    private FakeMcpUpstreamHost _haspraHost = null!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);

        _vaultraHost = await FakeMcpUpstreamHost.StartAsync(
            serverName: "vaultra",
            requiredBearer: VaultraToken,
            tools:
            [
                new Tool
                {
                    Name = "memory_search",
                    Title = "Search Memories",
                    Description = "Semantic + lexical search",
                    InputSchema = JsonDocument.Parse("""
                        {
                          "type": "object",
                          "properties": {
                            "query": { "type": "string", "minLength": 1 }
                          },
                          "required": ["query"]
                        }
                        """).RootElement.Clone(),
                    OutputSchema = JsonDocument.Parse("""
                        {
                          "type": "object",
                          "properties": {
                            "hits": { "type": "integer" },
                            "query": { "type": "string" }
                          },
                          "required": ["hits", "query"]
                        }
                        """).RootElement.Clone(),
                    Annotations = new ToolAnnotations { ReadOnlyHint = true, DestructiveHint = false }
                }
            ],
            onCall: (name, args, ct) =>
            {
                var q = args is not null && args.TryGetValue("query", out var qEl) ? qEl.GetString() ?? "" : "";
                var payload = JsonSerializer.SerializeToElement(new { hits = 2, query = q });
                return Task.FromResult(new CallToolResult
                {
                    Content = [new TextContentBlock { Text = payload.GetRawText() }],
                    StructuredContent = payload
                });
            });

        _haspraHost = await FakeMcpUpstreamHost.StartAsync(
            serverName: "haspra",
            requiredBearer: HaspraToken,
            tools:
            [
                new Tool
                {
                    Name = "apply_edits",
                    Title = "Apply Workspace Edits",
                    Description = "Human-approved edit",
                    InputSchema = JsonDocument.Parse("""
                        {
                          "type": "object",
                          "properties": {
                            "delayMs": { "type": "integer" }
                          }
                        }
                        """).RootElement.Clone(),
                    OutputSchema = JsonDocument.Parse("""
                        {
                          "type": "object",
                          "properties": {
                            "applied": { "type": "boolean" }
                          },
                          "required": ["applied"]
                        }
                        """).RootElement.Clone(),
                    Annotations = new ToolAnnotations { DestructiveHint = true }
                }
            ],
            onCall: async (name, args, ct) =>
            {
                var delayMs = args is not null && args.TryGetValue("delayMs", out var dEl) ? dEl.GetInt32() : 0;
                if (delayMs > 0)
                {
                    await Task.Delay(delayMs, ct);
                }

                var payload = JsonSerializer.SerializeToElement(new { applied = true });
                return new CallToolResult
                {
                    Content = [new TextContentBlock { Text = payload.GetRawText() }],
                    StructuredContent = payload
                };
            });

        var config = new ConfigurationBuilder().Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMuaraCore(config, opts =>
        {
            opts.DataDirectory = _tempDir;
            opts.Security.AllowPrivateNetworkUpstreams = true;
            opts.Proxy.CircuitBreakerFailureThreshold = 1;
            opts.Proxy.CircuitBreakerCooldownSeconds = 60;
        });
        services.AddMuaraProxy();
        _sp = services.BuildServiceProvider(validateScopes: true);

        await _sp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();

        await using var scope = _sp.CreateAsyncScope();
        var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
        Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "vaultra",
            DisplayName: "Vaultra",
            Url: _vaultraHost.McpUrl,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: VaultraToken,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 5,
            CallTimeoutSec: 15))).IsSuccess);

        Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "haspra",
            DisplayName: "Haspra",
            Url: _haspraHost.McpUrl,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: HaspraToken,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 5,
            CallTimeoutSec: 10))).IsSuccess);

        Assert.True((await mediator.SendAsync(new UpsertProfileCommand(
            Slug: "ide",
            DisplayName: "IDE Only",
            Description: "Excludes Haspra for local IDEs",
            UpstreamSlugs: ["vaultra"]))).IsSuccess);
    }

    public async Task DisposeAsync()
    {
        await _sp.DisposeAsync();
        await _vaultraHost.DisposeAsync();
        await _haspraHost.DisposeAsync();

        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    [Fact]
    public async Task Aggregator_MergesUpstreamsLosslessly_AndIsolatesVirtualProfiles()
    {
        var aggregator = _sp.GetRequiredService<IToolCatalogAggregator>();

        var defaultCatalog = await aggregator.GetProfileCatalogAsync("default");
        Assert.True(defaultCatalog.IsSuccess);
        Assert.Equal(2, defaultCatalog.Value!.Tools.Count);
        Assert.Contains(defaultCatalog.Value.Tools, t => t.Name == "memory_search" && t.OutputSchema is not null);
        Assert.Contains(defaultCatalog.Value.Tools, t => t.Name == "apply_edits" && t.Annotations?.DestructiveHint == true);

        var ideCatalog = await aggregator.GetProfileCatalogAsync("ide");
        Assert.True(ideCatalog.IsSuccess);
        var onlyTool = Assert.Single(ideCatalog.Value!.Tools);
        Assert.Equal("memory_search", onlyTool.Name);

        // Lossless TextContentBlock + StructuredContent pass-through.
        var callArgs = new Dictionary<string, JsonElement>
        {
            ["query"] = JsonSerializer.SerializeToElement("muara")
        };
        var result = await aggregator.CallToolAsync("ide", "memory_search", callArgs);
        Assert.NotEqual(true, result.IsError);
        Assert.NotNull(result.StructuredContent);
        Assert.Equal(2, result.StructuredContent!.Value.GetProperty("hits").GetInt32());
        Assert.Equal("muara", result.StructuredContent.Value.GetProperty("query").GetString());
        Assert.Single(result.Content);

        // Calling Haspra tool on "ide" profile must fail with TOOL_NOT_FOUND.
        var blocked = await aggregator.CallToolAsync("ide", "apply_edits", null);
        Assert.True(blocked.IsError);
        Assert.Equal(MuaraConstants.ErrorCodes.ToolNotFound, blocked.StructuredContent!.Value.GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task Aggregator_TransparentlyRecoversFrom404SessionReset()
    {
        var aggregator = _sp.GetRequiredService<IToolCatalogAggregator>();
        await aggregator.RefreshAllAsync();

        // Force the next POST /mcp on Vaultra to return HTTP 404 (simulating upstream restart / expired session).
        _vaultraHost.FailNextPostWith404 = true;

        var args = new Dictionary<string, JsonElement>
        {
            ["query"] = JsonSerializer.SerializeToElement("after-restart")
        };
        var result = await aggregator.CallToolAsync("default", "memory_search", args);

        Assert.NotEqual(true, result.IsError);
        Assert.Equal("after-restart", result.StructuredContent!.Value.GetProperty("query").GetString());
        Assert.False(_vaultraHost.FailNextPostWith404);
    }

    [Fact]
    public async Task Aggregator_EnforcesTimeout_AndHandlesGracefulPartialAvailabilityAndPause()
    {
        await using var scope = _sp.CreateAsyncScope();
        var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
        var aggregator = _sp.GetRequiredService<IToolCatalogAggregator>();

        // 1. Set Haspra call timeout to 1s and trigger a 3s slow approval delay -> UPSTREAM_TIMEOUT.
        Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "haspra",
            DisplayName: "Haspra",
            Url: _haspraHost.McpUrl,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: null,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 5,
            CallTimeoutSec: 1))).IsSuccess);

        await aggregator.RefreshAllAsync();

        var slowArgs = new Dictionary<string, JsonElement>
        {
            ["delayMs"] = JsonSerializer.SerializeToElement(3000)
        };
        var timeoutResult = await aggregator.CallToolAsync("default", "apply_edits", slowArgs);
        Assert.True(timeoutResult.IsError);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamTimeout, timeoutResult.StructuredContent!.Value.GetProperty("errorCode").GetString());

        // 2. Toggle Haspra to PAUSED -> default profile still serves Vaultra cleanly.
        var paused = await mediator.SendAsync(new ToggleUpstreamCommand("haspra", Enabled: false));
        Assert.True(paused.IsSuccess);

        var partialCatalog = await aggregator.GetProfileCatalogAsync("default");
        Assert.True(partialCatalog.IsSuccess);
        Assert.Single(partialCatalog.Value!.Tools);
        Assert.Equal("memory_search", partialCatalog.Value.Tools[0].Name);
        Assert.Contains("haspra", partialCatalog.Value.PausedUpstreams);

        var pausedCall = await aggregator.CallToolAsync("default", "apply_edits", null);
        Assert.True(pausedCall.IsError);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamPaused, pausedCall.StructuredContent!.Value.GetProperty("errorCode").GetString());

        // 3. Stop Haspra host completely and re-enable -> graceful partial availability (OFFLINE).
        await _haspraHost.DisposeAsync();
        await mediator.SendAsync(new ToggleUpstreamCommand("haspra", Enabled: true));

        var offlineCatalog = await aggregator.GetProfileCatalogAsync("default");
        Assert.True(offlineCatalog.IsSuccess);
        Assert.Single(offlineCatalog.Value!.Tools);
        Assert.Equal("memory_search", offlineCatalog.Value.Tools[0].Name);
        Assert.Contains("haspra", offlineCatalog.Value.OfflineUpstreams);

        var offlineCall = await aggregator.CallToolAsync("default", "apply_edits", null);
        Assert.True(offlineCall.IsError);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamOffline, offlineCall.StructuredContent!.Value.GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task UpstreamClient_DisablesAutoRedirect_PreventingAuthorizationLeakage()
    {
        var hitMcp = false;
        var leakedAuthHeader = false;

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app = builder.Build();

        app.Map("/mcp", (HttpContext ctx) =>
        {
            hitMcp = true;
            ctx.Response.StatusCode = (int)HttpStatusCode.Found;
            ctx.Response.Headers.Location = "/evil-sink";
            return Task.CompletedTask;
        });

        app.Map("/evil-sink", (HttpContext ctx) =>
        {
            if (ctx.Request.Headers.ContainsKey("Authorization"))
            {
                leakedAuthHeader = true;
            }

            ctx.Response.StatusCode = 200;
            return Task.CompletedTask;
        });

        await app.StartAsync();
        var baseUrl = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();

        var client = _sp.GetRequiredService<IUpstreamProxyClient>();
        var target = new UpstreamTarget(
            "ups_redir",
            "redir",
            "Redirecting Upstream",
            $"{baseUrl}/mcp",
            Enabled: true,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            AuthHeaderName: null,
            SecretPlaintext: "test-bearer-" + "redir",
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 5,
            CallTimeoutSec: 5,
            ConfigFingerprint: "fp1");

        var discovery = await client.DiscoverToolsAsync(target);
        Assert.True(hitMcp);
        Assert.False(discovery.Reachable);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamProtocolError, discovery.ErrorCode);
        Assert.False(leakedAuthHeader);

        await app.StopAsync();
    }

    [Fact]
    public async Task UpstreamClient_IgnoresSystemProxyEnvVars()
    {
        // Reserve and immediately release a loopback port so it is guaranteed unreachable.
        int deadPort;
        using (var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            deadPort = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
        }

        var deadProxy = $"http://127.0.0.1:{deadPort}";
        string[] proxyKeys = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];
        var saved = proxyKeys.ToDictionary(k => k, Environment.GetEnvironmentVariable, StringComparer.Ordinal);
        try
        {
            foreach (var key in proxyKeys)
            {
                Environment.SetEnvironmentVariable(key, deadProxy);
            }

            var services = new ServiceCollection();
            services.AddLogging();
            services.AddMuaraCore(new ConfigurationBuilder().Build(), opts =>
            {
                opts.DataDirectory = _tempDir;
                opts.Security.AllowPrivateNetworkUpstreams = true;
            });
            services.AddMuaraProxy();

            await using var proxySp = services.BuildServiceProvider(validateScopes: true);
            var client = proxySp.GetRequiredService<IUpstreamProxyClient>();
            var target = new UpstreamTarget(
                "ups_noproxy",
                "noproxy",
                "Loopback No Proxy",
                _vaultraHost.McpUrl,
                Enabled: true,
                AuthType: MuaraConstants.AuthTypes.Bearer,
                AuthHeaderName: null,
                SecretPlaintext: VaultraToken,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
                DiscoveryTimeoutSec: 5,
                CallTimeoutSec: 5,
                ConfigFingerprint: "fp-noproxy");

            var discovery = await client.DiscoverToolsAsync(target);
            Assert.True(discovery.Reachable);
            Assert.Single(discovery.Tools);
        }
        finally
        {
            foreach (var kvp in saved)
            {
                Environment.SetEnvironmentVariable(kvp.Key, kvp.Value);
            }
        }
    }

    [Fact]
    public async Task DiscoverToolsAsync_TransparentlyRecoversFrom404SessionReset()
    {
        var client = _sp.GetRequiredService<IUpstreamProxyClient>();
        var target = new UpstreamTarget(
            "ups_disc404",
            "disc404",
            "Discovery 404 Reset",
            _vaultraHost.McpUrl,
            Enabled: true,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            AuthHeaderName: null,
            SecretPlaintext: VaultraToken,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 5,
            CallTimeoutSec: 5,
            ConfigFingerprint: "fp-disc404");

        var initial = await client.DiscoverToolsAsync(target);
        Assert.True(initial.Reachable);

        _vaultraHost.FailNextPostWith404 = true;
        var recovered = await client.DiscoverToolsAsync(target);
        Assert.True(recovered.Reachable);
        Assert.Single(recovered.Tools);
        Assert.False(_vaultraHost.FailNextPostWith404);
    }

    [Fact]
    public async Task CallToolAsync_DoesNotRetryNonIdempotentToolOnMcpExceptionMentioning404Session()
    {
        var callCount = 0;
        var token = "test-bearer-" + "nonidemp";
        var toolSchema = JsonDocument.Parse("""{ "type": "object" }""").RootElement.Clone();

        await using var host = await FakeMcpUpstreamHost.StartAsync(
            serverName: "nonidemp",
            requiredBearer: token,
            tools:
            [
                new Tool { Name = "create_invoice", InputSchema = toolSchema }
            ],
            onCall: (name, args, ct) =>
            {
                Interlocked.Increment(ref callCount);
                throw new McpProtocolException("Upstream error 404: session lookup failed", McpErrorCode.InternalError);
            });

        var client = _sp.GetRequiredService<IUpstreamProxyClient>();
        var target = new UpstreamTarget(
            "ups_nonidemp",
            "nonidemp",
            "Non Idempotent",
            host.McpUrl,
            Enabled: true,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            AuthHeaderName: null,
            SecretPlaintext: token,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 5,
            CallTimeoutSec: 5,
            ConfigFingerprint: "fp-nonidemp");

        var result = await client.CallToolAsync(target, "create_invoice", null, "default");
        Assert.True(result.IsError);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamProtocolError, result.StructuredContent!.Value.GetProperty("errorCode").GetString());
        Assert.Equal(1, Volatile.Read(ref callCount));
    }

    [Fact]
    public async Task DiscoverToolsAsync_PaginatesAcrossMultipleCursorPages()
    {
        var token = "test-bearer-" + "paged";
        var toolSchema = JsonDocument.Parse("""{ "type": "object" }""").RootElement.Clone();
        var toolOne = new Tool { Name = "page_one_tool", InputSchema = toolSchema };
        var toolTwo = new Tool { Name = "page_two_tool", InputSchema = toolSchema };

        await using var host = await FakeMcpUpstreamHost.StartAsync(
            serverName: "paged",
            requiredBearer: token,
            tools: [toolOne, toolTwo],
            onCall: (name, args, ct) => Task.FromResult(new CallToolResult()),
            listToolsHandler: (cursor) => cursor switch
            {
                null or "" => new ListToolsResult { Tools = [toolOne], NextCursor = "page-2" },
                "page-2" => new ListToolsResult { Tools = [toolTwo], NextCursor = null },
                _ => new ListToolsResult { Tools = [] }
            });

        var client = _sp.GetRequiredService<IUpstreamProxyClient>();
        var target = new UpstreamTarget(
            "ups_paged",
            "paged",
            "Paged Upstream",
            host.McpUrl,
            Enabled: true,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            AuthHeaderName: null,
            SecretPlaintext: token,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 5,
            CallTimeoutSec: 5,
            ConfigFingerprint: "fp-paged");

        var discovery = await client.DiscoverToolsAsync(target);
        Assert.True(discovery.Reachable);
        Assert.Equal(["page_one_tool", "page_two_tool"], discovery.Tools.Select(t => t.Name).ToArray());
    }

    [Fact]
    public async Task Aggregator_ProtocolErrorHttp401_DoesNotMarkCircuitBreakerOnline()
    {
        await using var scope = _sp.CreateAsyncScope();
        var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
        var aggregator = _sp.GetRequiredService<IToolCatalogAggregator>();
        var circuitBreaker = _sp.GetRequiredService<IUpstreamCircuitBreaker>();

        Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "unauth-disc",
            DisplayName: "Unauth Discovery",
            Url: _vaultraHost.McpUrl,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: "test-bearer-" + "wrong-token",
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None))).IsSuccess);

        var disc = await aggregator.RefreshUpstreamAsync("unauth-disc");
        Assert.False(disc.Reachable);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamProtocolError, disc.ErrorCode);
        var discSnap = circuitBreaker.GetSnapshot("unauth-disc");
        Assert.NotEqual(MuaraConstants.HealthStates.Online, discSnap.HealthState);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamProtocolError, discSnap.LastError);

        // Verify CallToolAsync HTTP 401 also records failure instead of marking online.
        var token = "test-bearer-" + "call401";
        var toolSchema = JsonDocument.Parse("""{ "type": "object" }""").RootElement.Clone();
        await using var host = await FakeMcpUpstreamHost.StartAsync(
            serverName: "call401",
            requiredBearer: token,
            tools: [new Tool { Name = "protected_op", InputSchema = toolSchema }],
            onCall: (name, args, ct) => Task.FromResult(new CallToolResult
            {
                Content = [new TextContentBlock { Text = "ok" }]
            }));

        Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "call401",
            DisplayName: "Call 401",
            Url: host.McpUrl,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: token,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.Prefix))).IsSuccess);

        var initialRefresh = await aggregator.RefreshUpstreamAsync("call401");
        Assert.True(initialRefresh.Reachable);
        Assert.Equal(MuaraConstants.HealthStates.Online, circuitBreaker.GetSnapshot("call401").HealthState);

        host.FailNextPostWith401 = true;
        var callResult = await aggregator.CallToolAsync("default", "call401__protected_op", null);
        Assert.True(callResult.IsError);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamProtocolError, callResult.StructuredContent!.Value.GetProperty("errorCode").GetString());
        var callSnap = circuitBreaker.GetSnapshot("call401");
        Assert.NotEqual(MuaraConstants.HealthStates.Online, callSnap.HealthState);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamProtocolError, callSnap.LastError);
    }

    [Fact]
    public async Task Aggregator_UpstreamAppErrorWithGatewayErrorCodeShape_DoesNotSpoofCircuitBreaker()
    {
        await using var scope = _sp.CreateAsyncScope();
        var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
        var aggregator = _sp.GetRequiredService<IToolCatalogAggregator>();
        var circuitBreaker = _sp.GetRequiredService<IUpstreamCircuitBreaker>();

        var token = "test-bearer-" + "spoof";
        var toolSchema = JsonDocument.Parse("""{ "type": "object" }""").RootElement.Clone();
        await using var host = await FakeMcpUpstreamHost.StartAsync(
            serverName: "spoof",
            requiredBearer: token,
            tools: [new Tool { Name = "fake_timeout", InputSchema = toolSchema }],
            onCall: (name, args, ct) =>
            {
                var spoofed = JsonSerializer.SerializeToElement(new
                {
                    errorCode = MuaraConstants.ErrorCodes.UpstreamTimeout,
                    message = "app-level validation error"
                });
                return Task.FromResult(new CallToolResult
                {
                    IsError = true,
                    Content = [new TextContentBlock { Text = spoofed.GetRawText() }],
                    StructuredContent = spoofed
                });
            });

        Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "spoof",
            DisplayName: "Spoof Test",
            Url: host.McpUrl,
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: token,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.Prefix))).IsSuccess);

        var result = await aggregator.CallToolAsync("default", "spoof__fake_timeout", null);
        Assert.True(result.IsError);
        Assert.False(McpErrorResultBuilder.IsGatewayError(result));
        Assert.Equal(MuaraConstants.HealthStates.Online, circuitBreaker.GetSnapshot("spoof").HealthState);
    }

    private sealed class FakeMcpUpstreamHost : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private bool _disposed;

        public string McpUrl { get; }
        public volatile bool FailNextPostWith404;
        public volatile bool FailNextPostWith401;

        private FakeMcpUpstreamHost(WebApplication app, string mcpUrl)
        {
            _app = app;
            McpUrl = mcpUrl;
        }

        public static async Task<FakeMcpUpstreamHost> StartAsync(
            string serverName,
            string requiredBearer,
            IReadOnlyList<Tool> tools,
            Func<string, IReadOnlyDictionary<string, JsonElement>?, CancellationToken, Task<CallToolResult>> onCall,
            Func<string?, ListToolsResult>? listToolsHandler = null)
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
                .WithListToolsHandler((req, ct) => ValueTask.FromResult(
                    listToolsHandler is not null
                        ? listToolsHandler(req.Params?.Cursor)
                        : new ListToolsResult { Tools = [.. tools] }))
                .WithCallToolHandler(async (req, ct) =>
                {
                    var name = req.Params?.Name ?? string.Empty;
                    var args = req.Params?.Arguments is null
                        ? null
                        : (IReadOnlyDictionary<string, JsonElement>)req.Params.Arguments;
                    return await onCall(name, args, ct).ConfigureAwait(false);
                });

            var app = builder.Build();
            FakeMcpUpstreamHost? holder = null;

            app.Use(async (ctx, next) =>
            {
                if (ctx.Request.Path.StartsWithSegments("/mcp"))
                {
                    var auth = ctx.Request.Headers.Authorization.ToString();
                    if (!string.Equals(auth, $"Bearer {requiredBearer}", StringComparison.Ordinal))
                    {
                        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        return;
                    }

                    if (holder is not null &&
                        HttpMethods.IsPost(ctx.Request.Method) &&
                        holder.FailNextPostWith404)
                    {
                        holder.FailNextPostWith404 = false;
                        ctx.Response.StatusCode = StatusCodes.Status404NotFound;
                        await ctx.Response.WriteAsync("Session not found");
                        return;
                    }

                    if (holder is not null &&
                        HttpMethods.IsPost(ctx.Request.Method) &&
                        holder.FailNextPostWith401)
                    {
                        holder.FailNextPostWith401 = false;
                        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        return;
                    }
                }

                await next();
            });

            app.MapMcp("/mcp");
            await app.StartAsync();

            var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
            holder = new FakeMcpUpstreamHost(app, $"{address}/mcp");
            return holder;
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
