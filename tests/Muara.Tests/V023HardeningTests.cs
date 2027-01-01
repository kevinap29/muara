using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Proxy;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Endpoints;
using Muara.Server.Features.Auth;
using Muara.Server.Security;
using Muara.Server.Services;
using Xunit;
using HostOptions = Muara.Core.Common.HostOptions;

namespace Muara.Tests;

public sealed class V023HardeningTests
{
    private const string OwnerPassphrase = "muara-v023-hardening-pass";
    private const string LoopbackCallback = "http://127.0.0.1:44555/cb";
    private static readonly string SyntheticPat = "mur_" + "live_" + "v023testsecret0001";
    private static readonly string SyntheticHaspra = "haspra_" + "live_" + "v023secret0002";
    private static readonly string SyntheticVaultra = "vlt_" + "live_" + "v023secret0003";
    private static readonly string SyntheticBearer = "tok" + "bearervalue999999";
    private static readonly string SyntheticPemBegin = "-----BEGIN " + "PRIVATE KEY-----";
    private static readonly string SyntheticPemEnd = "-----END " + "PRIVATE KEY-----";

    [Fact]
    public async Task TC01_TC02_AuditAttribution_OverviewTelemetry_ToolHints_AndFavicon()
    {
        var toolSchema = JsonDocument.Parse("""
            {
              "type": "object",
              "properties": {
                "msg": { "type": "string" }
              }
            }
            """).RootElement.Clone();

        await using var upstream = await FakeMcpUpstreamHost.StartAsync(
            serverName: "attr-server",
            tools:
            [
                new Tool
                {
                    Name = "echo",
                    Description = "Echo tool",
                    InputSchema = toolSchema
                },
                new Tool
                {
                    Name = "app_err",
                    Description = "App error tool",
                    InputSchema = toolSchema
                },
                new Tool
                {
                    Name = $"secret_tool_{SyntheticPat}",
                    Description = "Tool with secret in name",
                    InputSchema = toolSchema,
                    Annotations = new ToolAnnotations
                    {
                        ReadOnlyHint = false,
                        DestructiveHint = true,
                        OpenWorldHint = false
                    }
                }
            ],
            onCall: (name, args, _) =>
            {
                if (name == "app_err")
                {
                    var payload = JsonSerializer.SerializeToElement(new { detail = "domain validation failed" });
                    return Task.FromResult(new CallToolResult
                    {
                        IsError = true,
                        Content = [new TextContentBlock { Text = payload.GetRawText() }],
                        StructuredContent = payload
                    });
                }

                var msg = args is not null && args.TryGetValue("msg", out var m) ? m.GetString() ?? "" : "";
                var ok = JsonSerializer.SerializeToElement(new { echoed = msg });
                return Task.FromResult(new CallToolResult
                {
                    Content = [new TextContentBlock { Text = ok.GetRawText() }],
                    StructuredContent = ok
                });
            });

        await using var harness = await V023Harness.StartAsync(opts =>
        {
            opts.Security.AllowPrivateNetworkUpstreams = true;
            opts.Proxy.CircuitBreakerFailureThreshold = 1;
            opts.Proxy.CircuitBreakerCooldownSeconds = 60;
        });

        await using (var scope = harness.App.Services.CreateAsyncScope())
        {
            var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
            Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "attr-http",
                DisplayName: "Attr HTTP",
                Url: upstream.McpUrl,
                Enabled: true,
                AuthType: MuaraConstants.AuthTypes.None,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
                DiscoveryTimeoutSec: 5,
                CallTimeoutSec: 10))).IsSuccess);

            Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "paused-attr",
                DisplayName: "Paused Attr",
                Url: upstream.McpUrl,
                Enabled: false,
                AuthType: MuaraConstants.AuthTypes.None,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.Prefix,
                DiscoveryTimeoutSec: 5,
                CallTimeoutSec: 10))).IsSuccess);

            Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "offline-attr",
                DisplayName: "Offline Attr",
                Url: "http://127.0.0.1:1/mcp",
                Enabled: true,
                AuthType: MuaraConstants.AuthTypes.None,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.Prefix,
                DiscoveryTimeoutSec: 2,
                CallTimeoutSec: 2))).IsSuccess);
        }

        await harness.App.Services.GetRequiredService<IToolCatalogAggregator>().RefreshAllAsync();

        // Favicon 204 on Admin, 404 on Public.
        Assert.Equal(HttpStatusCode.NoContent, (await harness.AdminClient.GetAsync("/favicon.ico")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await harness.PublicClient.GetAsync("/favicon.ico")).StatusCode);

        // Tool Inspector redacts tool.Name and returns DestructiveHint / OpenWorldHint.
        var toolsResp = await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/upstreams/attr-http/tools");
        Assert.Equal(HttpStatusCode.OK, toolsResp.StatusCode);
        var toolsRaw = await toolsResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain(SyntheticPat, toolsRaw, StringComparison.Ordinal);
        var inspector = JsonSerializer.Deserialize<AdminEndpoints.UpstreamToolInspectorResponse>(
            toolsRaw,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(inspector);
        var hinted = Assert.Single(inspector.Tools, t => t.Name == "secret_tool_[REDACTED]");
        Assert.False(hinted.ReadOnlyHint);
        Assert.True(hinted.DestructiveHint);
        Assert.False(hinted.OpenWorldHint);

        // Seed credentials for overview alerts: default client (unconfigured), 1 PAT expiring in 3d, 1 PAT in 30d, 1 dynamic client in 2d.
        var expiringPatResp = await harness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/pats", new
        {
            name = "expiring-soon-pat",
            expiresUtc = DateTimeOffset.UtcNow.AddDays(3)
        });
        Assert.Equal(HttpStatusCode.Created, expiringPatResp.StatusCode);
        var patToken = (await expiringPatResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("plaintextToken").GetString()!;

        Assert.Equal(
            HttpStatusCode.Created,
            (await harness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/pats", new
            {
                name = "long-lived-pat",
                expiresUtc = DateTimeOffset.UtcNow.AddDays(30)
            })).StatusCode);

        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            db.OAuthClients.Add(new OAuthClientEntity
            {
                ClientId = TokenCrypto.GenerateClientId(),
                ClientName = "Expiring Dynamic",
                RedirectUrisJson = JsonSerializer.Serialize(new[] { LoopbackCallback }),
                IsDynamic = true,
                TokenEndpointAuthMethod = "none",
                ExpiresUtc = DateTimeOffset.UtcNow.AddDays(2).ToString("O"),
                CreatedUtc = DateTimeOffset.UtcNow.ToString("O")
            });
            await db.SaveChangesAsync();
        }

        // Call echo (allow), app_err (non-gateway IsError), paused-attr__x, and offline-attr__x.
        var sessionId = await InitializeMcpSessionAsync(harness.PublicClient, patToken);
        await CallMcpToolAsync(harness.PublicClient, patToken, sessionId, "echo", new { msg = "hello" });
        await CallMcpToolAsync(harness.PublicClient, patToken, sessionId, "app_err", new { });
        await CallMcpToolAsync(harness.PublicClient, patToken, sessionId, "paused-attr__ping", new { });
        await CallMcpToolAsync(harness.PublicClient, patToken, sessionId, "offline-attr__ping", new { });

        var auditResp = await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/audit?limit=20");
        Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
        var auditRows = (await auditResp.Content.ReadFromJsonAsync<JsonElement>()).EnumerateArray().ToList();

        var echoAudit = Assert.Single(auditRows, a => a.GetProperty("toolName").GetString() == "echo");
        Assert.Equal("attr-http", echoAudit.GetProperty("upstreamSlug").GetString());
        Assert.Equal(MuaraConstants.TransportTypes.StreamableHttp, echoAudit.GetProperty("transportType").GetString());
        Assert.Equal(ServerConstants.Decisions.Allow, echoAudit.GetProperty("decision").GetString());

        var appErrAudit = Assert.Single(auditRows, a => a.GetProperty("toolName").GetString() == "app_err");
        Assert.Equal("attr-http", appErrAudit.GetProperty("upstreamSlug").GetString());
        Assert.Equal(MuaraConstants.TransportTypes.StreamableHttp, appErrAudit.GetProperty("transportType").GetString());
        Assert.Equal(ServerConstants.Decisions.Error, appErrAudit.GetProperty("decision").GetString());

        var pausedAudit = Assert.Single(auditRows, a => a.GetProperty("toolName").GetString() == "paused-attr__ping");
        Assert.Equal("paused-attr", pausedAudit.GetProperty("upstreamSlug").GetString());
        Assert.Equal(MuaraConstants.TransportTypes.StreamableHttp, pausedAudit.GetProperty("transportType").GetString());

        var offlineAudit = Assert.Single(auditRows, a => a.GetProperty("toolName").GetString() == "offline-attr__ping");
        Assert.Equal("offline-attr", offlineAudit.GetProperty("upstreamSlug").GetString());
        Assert.Equal(MuaraConstants.TransportTypes.StreamableHttp, offlineAudit.GetProperty("transportType").GetString());

        // Overview telemetry24h, upstreamStats24h, alerts.
        var overviewResp = await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/overview");
        Assert.Equal(HttpStatusCode.OK, overviewResp.StatusCode);
        var overview = await overviewResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, overview.GetProperty("unconfiguredOAuthClientsCount").GetInt32());
        Assert.Equal(2, overview.GetProperty("expiringCredentialsCount").GetInt32());

        var telemetry = overview.GetProperty("telemetry24h");
        Assert.True(telemetry.GetProperty("totalCalls").GetInt32() >= 4);
        Assert.True(telemetry.GetProperty("allowCalls").GetInt32() >= 1);
        Assert.True(telemetry.GetProperty("errorCalls").GetInt32() >= 3);
        Assert.False(telemetry.GetProperty("truncated").GetBoolean());
        Assert.True(telemetry.GetProperty("p95DurationMs").GetInt64() >= telemetry.GetProperty("avgDurationMs").GetInt64() ||
                    telemetry.GetProperty("totalCalls").GetInt32() <= 1);

        var stats = overview.GetProperty("upstreamStats24h");
        Assert.Equal(2, stats.GetProperty("attr-http").GetProperty("calls").GetInt32());
        Assert.True(stats.GetProperty("attr-http").GetProperty("lastDurationMs").GetInt64() >= 0);
    }

    [Fact]
    public async Task TC03_TC04_AuthCredentialDeleteAndOAuthClientUpdate()
    {
        await using var harness = await V023Harness.StartAsync();

        // Active PAT cannot be deleted (409); revoked can (204); missing is 404.
        var patResp = await harness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/pats", new { name = "delete-test-pat" });
        Assert.Equal(HttpStatusCode.Created, patResp.StatusCode);
        var patId = (await patResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("pat").GetProperty("id").GetString()!;

        Assert.Equal(HttpStatusCode.Conflict, (await harness.SendAdminJsonAsync(HttpMethod.Delete, $"/admin/api/pats/{patId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminJsonAsync(HttpMethod.Post, $"/admin/api/pats/{patId}/revoke")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminJsonAsync(HttpMethod.Delete, $"/admin/api/pats/{patId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await harness.SendAdminJsonAsync(HttpMethod.Delete, $"/admin/api/pats/{patId}")).StatusCode);

        // Expired PAT can be deleted (204).
        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        var expiredPatId = "pat_exp_" + Guid.NewGuid().ToString("N")[..8];
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            db.Pats.Add(new PatEntity
            {
                Id = expiredPatId,
                Name = "Expired PAT",
                TokenPrefix = "mur_live_exp00",
                TokenHash = TokenCrypto.ComputeSha256Hex("exp-pat-hash-seed"),
                ExpiresUtc = DateTimeOffset.UtcNow.AddHours(-1).ToString("O"),
                CreatedUtc = DateTimeOffset.UtcNow.AddDays(-2).ToString("O")
            });
            await db.SaveChangesAsync();
        }
        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminJsonAsync(HttpMethod.Delete, $"/admin/api/pats/{expiredPatId}")).StatusCode);

        // Configure Default Local Client via PUT -> flips unconfiguredOAuthClientsCount from 1 to 0.
        var clientsJson = await (await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/oauth-clients")).Content.ReadFromJsonAsync<JsonElement>();
        var defaultClientId = clientsJson.EnumerateArray()
            .First(c => c.GetProperty("clientName").GetString() == ServerConstants.DefaultOAuthClientName)
            .GetProperty("clientId").GetString()!;

        var overviewBefore = await (await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/overview")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(1, overviewBefore.GetProperty("unconfiguredOAuthClientsCount").GetInt32());

        var badPut = await harness.SendAdminJsonAsync(HttpMethod.Put, $"/admin/api/oauth-clients/{defaultClientId}", new
        {
            clientName = "Updated Default",
            redirectUris = new[] { "https://evil.example/cb" }
        });
        Assert.Equal(HttpStatusCode.BadRequest, badPut.StatusCode);

        var okPut = await harness.SendAdminJsonAsync(HttpMethod.Put, $"/admin/api/oauth-clients/{defaultClientId}", new
        {
            clientName = "Updated Default",
            redirectUris = new[] { LoopbackCallback },
            allowedProfileSlug = MuaraConstants.DefaultProfileSlug
        });
        Assert.Equal(HttpStatusCode.OK, okPut.StatusCode);
        var updatedDto = await okPut.Content.ReadFromJsonAsync<OAuthClientDto>(new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(updatedDto);
        Assert.Equal("Updated Default", updatedDto.ClientName);
        Assert.Equal([LoopbackCallback], updatedDto.RedirectUris);
        Assert.Equal(MuaraConstants.DefaultProfileSlug, updatedDto.AllowedProfileSlug);

        var overviewAfter = await (await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/overview")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, overviewAfter.GetProperty("unconfiguredOAuthClientsCount").GetInt32());

        // Active static client cannot be deleted (409); revoked can (204); PUT on revoked returns 409; missing returns 404.
        Assert.Equal(HttpStatusCode.Conflict, (await harness.SendAdminJsonAsync(HttpMethod.Delete, $"/admin/api/oauth-clients/{defaultClientId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminJsonAsync(HttpMethod.Post, $"/admin/api/oauth-clients/{defaultClientId}/revoke")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await harness.SendAdminJsonAsync(HttpMethod.Put, $"/admin/api/oauth-clients/{defaultClientId}", new
        {
            clientName = "Should Fail",
            redirectUris = new[] { LoopbackCallback }
        })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminJsonAsync(HttpMethod.Delete, $"/admin/api/oauth-clients/{defaultClientId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await harness.SendAdminJsonAsync(HttpMethod.Put, "/admin/api/oauth-clients/missing", new
        {
            clientName = "Missing",
            redirectUris = new[] { LoopbackCallback }
        })).StatusCode);

        // Dynamic client: PUT rejected (409); active DELETE rejected (409); expired DELETE succeeds (204).
        var activeDynId = TokenCrypto.GenerateClientId();
        var expiredDynId = TokenCrypto.GenerateClientId();
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            db.OAuthClients.AddRange(
                new OAuthClientEntity
                {
                    ClientId = activeDynId,
                    ClientName = "Active Dyn",
                    RedirectUrisJson = JsonSerializer.Serialize(new[] { LoopbackCallback }),
                    IsDynamic = true,
                    TokenEndpointAuthMethod = "none",
                    ExpiresUtc = DateTimeOffset.UtcNow.AddDays(5).ToString("O"),
                    CreatedUtc = DateTimeOffset.UtcNow.ToString("O")
                },
                new OAuthClientEntity
                {
                    ClientId = expiredDynId,
                    ClientName = "Expired Dyn",
                    RedirectUrisJson = JsonSerializer.Serialize(new[] { LoopbackCallback }),
                    IsDynamic = true,
                    TokenEndpointAuthMethod = "none",
                    ExpiresUtc = DateTimeOffset.UtcNow.AddHours(-2).ToString("O"),
                    CreatedUtc = DateTimeOffset.UtcNow.AddDays(-5).ToString("O")
                });
            await db.SaveChangesAsync();
        }

        Assert.Equal(HttpStatusCode.Conflict, (await harness.SendAdminJsonAsync(HttpMethod.Put, $"/admin/api/oauth-clients/{activeDynId}", new
        {
            clientName = "No Edit Dyn",
            redirectUris = new[] { LoopbackCallback }
        })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await harness.SendAdminJsonAsync(HttpMethod.Delete, $"/admin/api/oauth-clients/{activeDynId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminJsonAsync(HttpMethod.Delete, $"/admin/api/oauth-clients/{expiredDynId}")).StatusCode);
    }

    [Fact]
    public async Task TC05_OAuthHardening_TokenThresholdReturns429_AndAuthorizeRejectsUnknownScope()
    {
        await using var harness = await V023Harness.StartAsync(opts =>
        {
            opts.Auth.ConsentMaxFailures = 2;
        });

        // Authorize scope validation.
        var createResp = await harness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/oauth-clients", new
        {
            clientName = "Scope Test",
            redirectUris = new[] { LoopbackCallback },
            confidential = false
        });
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
        var clientId = (await createResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("client").GetProperty("clientId").GetString()!;
        var challenge = TokenCrypto.ComputePkceS256Challenge(new string('v', 43));

        var badScopeResp = await harness.PublicClient.GetAsync(
            $"/oauth/authorize?response_type=code&client_id={Uri.EscapeDataString(clientId)}&redirect_uri={Uri.EscapeDataString(LoopbackCallback)}&code_challenge={Uri.EscapeDataString(challenge)}&code_challenge_method=S256&scope=admin:all");
        Assert.Equal(HttpStatusCode.BadRequest, badScopeResp.StatusCode);
        var badScopeJson = await badScopeResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("invalid_scope", badScopeJson.GetProperty("error").GetString());

        var okScopeResp = await harness.PublicClient.GetAsync(
            $"/oauth/authorize?response_type=code&client_id={Uri.EscapeDataString(clientId)}&redirect_uri={Uri.EscapeDataString(LoopbackCallback)}&code_challenge={Uri.EscapeDataString(challenge)}&code_challenge_method=S256&scope=mcp:tools");
        Assert.Equal(HttpStatusCode.OK, okScopeResp.StatusCode);

        // /oauth/token threshold-crossing failure returns 429 + Retry-After immediately.
        var fail1 = await harness.PublicClient.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = "mur_client_missing"
        }));
        Assert.Equal(HttpStatusCode.Unauthorized, fail1.StatusCode);

        var fail2 = await harness.PublicClient.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = "mur_client_missing"
        }));
        Assert.Equal(HttpStatusCode.TooManyRequests, fail2.StatusCode);
        Assert.True(fail2.Headers.RetryAfter is not null || fail2.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task TC06_StdioUpstreamClient_HandshakeFailureCleansUp_AndBoundedDispose()
    {
        var options = Options.Create(new MuaraOptions
        {
            Security = new SecurityOptions
            {
                AllowStdioUpstreams = true,
                AllowedStdioCommands = ["dotnet"]
            },
            Proxy = new ProxyOptions
            {
                StdioShutdownTimeoutSeconds = 2
            }
        });

        await using var client = new StdioUpstreamClient(options, new OutputRedactor(), NullLoggerFactory.Instance);
        var target = new UpstreamTarget(
            Id: "ups_bad_stdio",
            Slug: "bad-stdio",
            DisplayName: "Bad Stdio",
            Url: string.Empty,
            Enabled: true,
            AuthType: MuaraConstants.AuthTypes.None,
            AuthHeaderName: null,
            SecretPlaintext: null,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 3,
            CallTimeoutSec: 3,
            ConfigFingerprint: "fp-bad-stdio",
            TransportType: MuaraConstants.TransportTypes.Stdio,
            StdioCommand: "dotnet",
            StdioArgs: ["--list-sdks"]);

        var discovery = await client.DiscoverToolsAsync(target);
        Assert.False(discovery.Reachable);
        Assert.NotNull(discovery.ErrorCode);

        // DisposeAsync returns promptly.
        var disposeTask = client.DisposeAsync().AsTask();
        Assert.Same(disposeTask, await Task.WhenAny(disposeTask, Task.Delay(TimeSpan.FromSeconds(5))));
    }

    [Fact]
    public async Task TC07_McpSessionRegistry_ValidateRefreshesLastSeen_AndDeleteVsDiscoveryRace()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "muara-race-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddMuaraCore(
                new Microsoft.Extensions.Configuration.ConfigurationBuilder().Build(),
                opts => opts.DataDirectory = tempDir);
            services.AddSingleton<IUpstreamCircuitBreaker, UpstreamCircuitBreaker>();

            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var fakeProxy = new BlockingProxyClient(started, release);
            services.AddSingleton<IUpstreamProxyClient>(fakeProxy);
            services.AddSingleton<IToolCatalogAggregator, ToolCatalogAggregator>();
            services.AddSingleton<McpSessionRegistry>();

            await using var sp = services.BuildServiceProvider();
            await sp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();

            // 1. ValidateSessionProfile refreshes LastSeenUtc only on matching profile.
            var registry = sp.GetRequiredService<McpSessionRegistry>();
            Assert.True(registry.BindSessionProfile("sess-alive", "default"));
            await Task.Delay(60);
            Assert.False(registry.ValidateSessionProfile("sess-alive", "other"));
            Assert.True(registry.ValidateSessionProfile("sess-alive", "default"));
            Assert.Equal(0, registry.EvictIdleSessions(TimeSpan.FromMilliseconds(45)));
            Assert.Equal(1, registry.ActiveSessionCount);
            await Task.Delay(70);
            Assert.Equal(1, registry.EvictIdleSessions(TimeSpan.FromMilliseconds(45)));
            Assert.Equal(0, registry.ActiveSessionCount);

            // 2. Delete-vs-Discovery race never resurrects deleted upstream in memory.
            var mediator = sp.GetRequiredService<IMediator>();
            Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "racy-ups",
                DisplayName: "Racy Upstream",
                Url: "https://example.com/mcp",
                AuthType: MuaraConstants.AuthTypes.None))).IsSuccess);

            var aggregator = sp.GetRequiredService<IToolCatalogAggregator>();
            var refreshTask = aggregator.RefreshUpstreamAsync("racy-ups");
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));

            var deleteResult = await mediator.SendAsync(new DeleteUpstreamCommand("racy-ups"));
            Assert.True(deleteResult.IsSuccess);

            release.SetResult();
            await refreshTask.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.Equal(0, aggregator.GetDiscoveredToolCount("racy-ups"));
            Assert.Empty(aggregator.GetUpstreamToolsSnapshot("racy-ups"));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task TC08_GetMcpSse_AntiBufferingHeaders_AndSessionErrorsPreserved()
    {
        await using var harness = await V023Harness.StartAsync();

        var patResp = await harness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/pats", new { name = "sse-get-pat" });
        Assert.Equal(HttpStatusCode.Created, patResp.StatusCode);
        var patToken = (await patResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("plaintextToken").GetString()!;

        // Missing session header -> 400.
        using (var noSessReq = new HttpRequestMessage(HttpMethod.Get, "/mcp"))
        {
            noSessReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", patToken);
            noSessReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
            using var noSessResp = await harness.PublicClient.SendAsync(noSessReq);
            Assert.Equal(HttpStatusCode.BadRequest, noSessResp.StatusCode);
        }

        // Unknown session header -> 404.
        using (var unknownSessReq = new HttpRequestMessage(HttpMethod.Get, "/mcp"))
        {
            unknownSessReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", patToken);
            unknownSessReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
            unknownSessReq.Headers.Add(ServerConstants.McpSessionIdHeaderName, "does-not-exist");
            using var unknownSessResp = await harness.PublicClient.SendAsync(unknownSessReq);
            Assert.Equal(HttpStatusCode.NotFound, unknownSessResp.StatusCode);
        }

        // Valid session GET /mcp -> headers + SSE anti-buffering arrive promptly (< 2s).
        var sessionId = await InitializeMcpSessionAsync(harness.PublicClient, patToken);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        using var sseReq = new HttpRequestMessage(HttpMethod.Get, "/mcp");
        sseReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", patToken);
        sseReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        sseReq.Headers.Add(ServerConstants.McpSessionIdHeaderName, sessionId);

        using var sseResp = await harness.PublicClient.SendAsync(sseReq, HttpCompletionOption.ResponseHeadersRead, cts.Token);
        Assert.Equal(HttpStatusCode.OK, sseResp.StatusCode);
        Assert.Equal("text/event-stream", sseResp.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no", sseResp.Headers.GetValues("X-Accel-Buffering").First());
        Assert.Contains("no-cache", sseResp.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("no-transform", sseResp.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        using var stream = await sseResp.Content.ReadAsStreamAsync(cts.Token);
        var buf = new byte[64];
        var read = await stream.ReadAsync(buf, cts.Token);
        Assert.True(read > 0, "Expected initial SSE keepalive/bytes within 2s on GET /mcp.");
        Assert.Equal(": ok\n\n", System.Text.Encoding.UTF8.GetString(buf, 0, read));
    }

    [Fact]
    public void TC09_Ipv6Prefix64_LockedEvictionGuard_AndTrustedProxyNetworks()
    {
        var hostOpts = new HostOptions();

        var ctxA = new DefaultHttpContext();
        ctxA.Connection.RemoteIpAddress = IPAddress.Parse("2001:db8:abcd:1::1");
        ClientIpResolver.CaptureDirectPeer(ctxA);

        var ctxB = new DefaultHttpContext();
        ctxB.Connection.RemoteIpAddress = IPAddress.Parse("2001:db8:abcd:1:ffff:ffff:ffff:ffff");
        ClientIpResolver.CaptureDirectPeer(ctxB);

        var keyA = ClientIpResolver.ResolveClientIpKey(ctxA, hostOpts);
        var keyB = ClientIpResolver.ResolveClientIpKey(ctxB, hostOpts);
        Assert.Equal("2001:db8:abcd:1::/64", keyA);
        Assert.Equal(keyA, keyB);

        var loopbackV6Ctx = new DefaultHttpContext();
        loopbackV6Ctx.Connection.RemoteIpAddress = IPAddress.IPv6Loopback;
        ClientIpResolver.CaptureDirectPeer(loopbackV6Ctx);
        Assert.Equal("::1", ClientIpResolver.ResolveClientIpKey(loopbackV6Ctx, hostOpts));

        var mappedV4Ctx = new DefaultHttpContext();
        mappedV4Ctx.Connection.RemoteIpAddress = IPAddress.Parse("::ffff:198.51.100.22");
        ClientIpResolver.CaptureDirectPeer(mappedV4Ctx);
        Assert.Equal("198.51.100.22", ClientIpResolver.ResolveClientIpKey(mappedV4Ctx, hostOpts));

        // Never evict actively locked-out bucket before unlocked bucket.
        var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);
        var limiter = new AuthRateLimiter(maxFailures: 2, window: TimeSpan.FromSeconds(60), maxBuckets: 2, timeProvider: clock);
        Assert.False(limiter.RecordFailure("1.1.1.1"));
        Assert.True(limiter.RecordFailure("1.1.1.1"));
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.False(limiter.RecordFailure("2.2.2.2"));
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.False(limiter.RecordFailure("3.3.3.3"));
        Assert.Equal(2, limiter.BucketCount);
        Assert.True(limiter.IsRateLimited("1.1.1.1", out _));
        Assert.False(limiter.IsRateLimited("2.2.2.2", out _));

        // TrustedProxyNetworks validation and KnownIPNetworks configuration.
        var badOpts = new MuaraOptions
        {
            Host = new HostOptions { TrustedProxyNetworks = ["not-a-cidr"] },
            Security = new SecurityOptions { OwnerPassphraseHash = PassphraseHasher.Hash(OwnerPassphrase) }
        };
        Assert.Contains(MuaraHostBuilder.ValidateStartupOptions(badOpts), e => e.Contains("TrustedProxyNetworks", StringComparison.Ordinal));

        var goodOpts = new MuaraOptions
        {
            Host = new HostOptions { TrustedProxyNetworks = ["172.17.0.0/16"] },
            Security = new SecurityOptions { OwnerPassphraseHash = PassphraseHasher.Hash(OwnerPassphrase) }
        };
        Assert.Empty(MuaraHostBuilder.ValidateStartupOptions(goodOpts));

        var fwdOptions = new ForwardedHeadersOptions();
        ClientIpResolver.ConfigureForwardedHeaders(fwdOptions, goodOpts.Host.TrustedProxyNetworks);
        Assert.Contains(fwdOptions.KnownIPNetworks, n => n.BaseAddress.Equals(IPAddress.Parse("172.17.0.0")) && n.PrefixLength == 16);
    }

    [Fact]
    public async Task TC10_PruneExpiredRecords_DeletesOldStaticOAuthTokensOnlyPastRetention()
    {
        await using var harness = await V023Harness.StartAsync();
        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        var now = DateTimeOffset.UtcNow;
        var staticClientId = TokenCrypto.GenerateClientId();

        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            db.OAuthClients.Add(new OAuthClientEntity
            {
                ClientId = staticClientId,
                ClientName = "Static Client",
                RedirectUrisJson = JsonSerializer.Serialize(new[] { LoopbackCallback }),
                IsDynamic = false,
                TokenEndpointAuthMethod = "none",
                CreatedUtc = now.AddDays(-10).ToString("O")
            });

            db.OAuthTokens.AddRange(
                new OAuthTokenEntity
                {
                    TokenHash = "hash-active",
                    TokenType = ServerConstants.TokenTypes.Access,
                    ClientId = staticClientId,
                    Scope = ServerConstants.DefaultOAuthScope,
                    ProfileSlug = MuaraConstants.DefaultProfileSlug,
                    FamilyId = "fam1",
                    ExpiresUtc = now.AddHours(1).ToString("O"),
                    RevokedUtc = null,
                    CreatedUtc = now.ToString("O")
                },
                new OAuthTokenEntity
                {
                    TokenHash = "hash-expired-old",
                    TokenType = ServerConstants.TokenTypes.Access,
                    ClientId = staticClientId,
                    Scope = ServerConstants.DefaultOAuthScope,
                    ProfileSlug = MuaraConstants.DefaultProfileSlug,
                    FamilyId = "fam2",
                    ExpiresUtc = now.AddDays(-2).ToString("O"),
                    RevokedUtc = null,
                    CreatedUtc = now.AddDays(-3).ToString("O")
                },
                new OAuthTokenEntity
                {
                    TokenHash = "hash-revoked-old",
                    TokenType = ServerConstants.TokenTypes.Refresh,
                    ClientId = staticClientId,
                    Scope = ServerConstants.DefaultOAuthScope,
                    ProfileSlug = MuaraConstants.DefaultProfileSlug,
                    FamilyId = "fam3",
                    ExpiresUtc = now.AddDays(30).ToString("O"),
                    RevokedUtc = now.AddDays(-2).ToString("O"),
                    CreatedUtc = now.AddDays(-3).ToString("O")
                },
                new OAuthTokenEntity
                {
                    TokenHash = "hash-revoked-recent",
                    TokenType = ServerConstants.TokenTypes.Refresh,
                    ClientId = staticClientId,
                    Scope = ServerConstants.DefaultOAuthScope,
                    ProfileSlug = MuaraConstants.DefaultProfileSlug,
                    FamilyId = "fam4",
                    ExpiresUtc = now.AddDays(30).ToString("O"),
                    RevokedUtc = now.AddHours(-1).ToString("O"),
                    CreatedUtc = now.AddDays(-1).ToString("O")
                });
            await db.SaveChangesAsync();
        }

        var probe = new UpstreamHealthProbeService(
            harness.App.Services.GetRequiredService<IToolCatalogAggregator>(),
            dbFactory,
            harness.App.Services.GetRequiredService<AdminEventBroadcaster>(),
            harness.App.Services.GetRequiredService<McpSessionRegistry>(),
            harness.App.Services.GetRequiredService<IOptions<MuaraOptions>>(),
            NullLogger<UpstreamHealthProbeService>.Instance);

        await probe.PruneExpiredRecordsAsync(now, CancellationToken.None);

        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            var remaining = await db.OAuthTokens.AsNoTracking().Select(t => t.TokenHash).ToListAsync();
            Assert.Contains("hash-active", remaining);
            Assert.Contains("hash-revoked-recent", remaining);
            Assert.DoesNotContain("hash-expired-old", remaining);
            Assert.DoesNotContain("hash-revoked-old", remaining);
        }
    }

    [Fact]
    public async Task TC12_LiveAuditPayloadBuffer_DefaultsOff_RedactsCapsClears_AndPortIsolated()
    {
        var toolSchema = JsonDocument.Parse("""{"type":"object"}""").RootElement.Clone();
        var bigResultText = new string('A', 6000) + $" Bearer {SyntheticBearer} {SyntheticPat} {SyntheticHaspra} {SyntheticVaultra}";

        await using var upstream = await FakeMcpUpstreamHost.StartAsync(
            serverName: "cap-server",
            tools: [new Tool { Name = "cap_tool", InputSchema = toolSchema }],
            onCall: (_, _, _) =>
            {
                var payload = JsonSerializer.SerializeToElement(new
                {
                    message = bigResultText,
                    pem = $"{SyntheticPemBegin}\nKEYDATA\n{SyntheticPemEnd}",
                    password = "super-secret-value"
                });
                return Task.FromResult(new CallToolResult
                {
                    Content = [new TextContentBlock { Text = payload.GetRawText() }],
                    StructuredContent = payload
                });
            });

        await using var harness = await V023Harness.StartAsync(opts =>
        {
            opts.Security.AllowPrivateNetworkUpstreams = true;
            opts.Security.AllowLivePayloadCapture = true;
        });

        await using (var scope = harness.App.Services.CreateAsyncScope())
        {
            var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
            Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "cap-http",
                DisplayName: "Cap HTTP",
                Url: upstream.McpUrl,
                AuthType: MuaraConstants.AuthTypes.None,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.None))).IsSuccess);
        }

        await harness.App.Services.GetRequiredService<IToolCatalogAggregator>().RefreshAllAsync();

        // Public port hard 404.
        Assert.Equal(HttpStatusCode.NotFound, (await harness.PublicClient.GetAsync("/admin/api/audit/capture")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await harness.PublicClient.GetAsync("/admin/api/audit/abc/payload")).StatusCode);

        // Defaults OFF on boot.
        var statusOff = await (await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/audit/capture"))
            .Content.ReadFromJsonAsync<LiveAuditCaptureStatusDto>(new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(statusOff);
        Assert.True(statusOff.AllowedByConfig);
        Assert.False(statusOff.Enabled);
        Assert.Equal(0, statusOff.BufferedCount);
        Assert.Equal(64, statusOff.MaxEntries);
        Assert.Equal(4096, statusOff.MaxBytesPerField);

        var patResp = await harness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/pats", new { name = "cap-pat" });
        var patToken = (await patResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("plaintextToken").GetString()!;
        var sessionId = await InitializeMcpSessionAsync(harness.PublicClient, patToken);

        // Call while OFF -> not buffered.
        await CallMcpToolAsync(harness.PublicClient, patToken, sessionId, "cap_tool", new { note = "off" });
        var auditOff = (await (await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/audit?limit=10")).Content.ReadFromJsonAsync<JsonElement>())
            .EnumerateArray().First(a => a.GetProperty("toolName").GetString() == "cap_tool");
        var offReqId = auditOff.GetProperty("requestId").GetString()!;
        Assert.Equal(HttpStatusCode.NotFound, (await harness.SendAdminJsonAsync(HttpMethod.Get, $"/admin/api/audit/{offReqId}/payload")).StatusCode);

        // Invalid duration rejected.
        Assert.Equal(HttpStatusCode.BadRequest, (await harness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/audit/capture", new { enabled = true, durationMinutes = 99 })).StatusCode);

        // Enable 15m capture.
        var enableResp = await harness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/audit/capture", new { enabled = true, durationMinutes = 15 });
        Assert.Equal(HttpStatusCode.OK, enableResp.StatusCode);
        var statusOn = await enableResp.Content.ReadFromJsonAsync<LiveAuditCaptureStatusDto>(new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.True(statusOn!.Enabled);
        Assert.NotNull(statusOn.ExpiresUtc);

        await CallMcpToolAsync(harness.PublicClient, patToken, sessionId, "cap_tool", new
        {
            api_key = "secret-api-key-val",
            note = $"Bearer {SyntheticBearer} {SyntheticPat} {SyntheticHaspra} {SyntheticVaultra}"
        });

        var auditRows = (await (await harness.SendAdminJsonAsync(HttpMethod.Get, "/admin/api/audit?limit=10")).Content.ReadFromJsonAsync<JsonElement>())
            .EnumerateArray().Where(a => a.GetProperty("toolName").GetString() == "cap_tool").ToList();
        var onReqId = auditRows.First(a => a.GetProperty("requestId").GetString() != offReqId).GetProperty("requestId").GetString()!;

        var payloadResp = await harness.SendAdminJsonAsync(HttpMethod.Get, $"/admin/api/audit/{onReqId}/payload");
        Assert.Equal(HttpStatusCode.OK, payloadResp.StatusCode);
        var payloadRaw = await payloadResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain(SyntheticBearer, payloadRaw, StringComparison.Ordinal);
        Assert.DoesNotContain(SyntheticPat, payloadRaw, StringComparison.Ordinal);
        Assert.DoesNotContain(SyntheticHaspra, payloadRaw, StringComparison.Ordinal);
        Assert.DoesNotContain(SyntheticVaultra, payloadRaw, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-api-key-val", payloadRaw, StringComparison.Ordinal);
        Assert.DoesNotContain("super-secret-value", payloadRaw, StringComparison.Ordinal);
        Assert.DoesNotContain(SyntheticPemBegin, payloadRaw, StringComparison.Ordinal);

        var payloadDto = JsonSerializer.Deserialize<LiveAuditPayloadDto>(payloadRaw, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        Assert.True(payloadDto.ResultTruncated);
        Assert.True(payloadDto.ResultBytes > 4096);
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(payloadDto.ResultJson) <= 4096);
        Assert.Contains("[REDACTED]", payloadDto.ArgsJson, StringComparison.Ordinal);

        // DELETE wipes immediately.
        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminJsonAsync(HttpMethod.Delete, "/admin/api/audit/capture")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await harness.SendAdminJsonAsync(HttpMethod.Get, $"/admin/api/audit/{onReqId}/payload")).StatusCode);

        // Ring buffer caps at 64 entries FIFO & kill-switch returns 403.
        var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);
        var unitBuf = new LiveAuditPayloadBuffer(
            Options.Create(new MuaraOptions { Security = new SecurityOptions { AllowLivePayloadCapture = true } }),
            new OutputRedactor(),
            clock);
        Assert.True(unitBuf.TrySetCapture(true, 1, out _));
        for (var i = 0; i < 70; i++)
        {
            unitBuf.Record($"req-{i}", clock.GetUtcNow(), "u", MuaraConstants.TransportTypes.StreamableHttp, "t", "allow", null, 1, null, new CallToolResult());
        }
        Assert.Equal(64, unitBuf.GetStatus().BufferedCount);
        Assert.False(unitBuf.TryGet("req-0", out _));
        Assert.True(unitBuf.TryGet("req-69", out _));
        clock.Advance(TimeSpan.FromMinutes(2));
        Assert.False(unitBuf.IsEnabled);
        Assert.Equal(0, unitBuf.GetStatus().BufferedCount);

        await using var disabledHarness = await V023Harness.StartAsync(opts =>
        {
            opts.Security.AllowLivePayloadCapture = false;
        });
        Assert.Equal(
            HttpStatusCode.Forbidden,
            (await disabledHarness.SendAdminJsonAsync(HttpMethod.Post, "/admin/api/audit/capture", new { enabled = true })).StatusCode);
    }

    private static async Task<string> InitializeMcpSessionAsync(HttpClient client, string bearerToken)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/mcp")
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
                    clientInfo = new { name = "v023-test", version = "1.0.0" }
                }
            })
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        using var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return resp.Headers.GetValues(ServerConstants.McpSessionIdHeaderName).First();
    }

    private static async Task<HttpResponseMessage> CallMcpToolAsync(
        HttpClient client,
        string bearerToken,
        string sessionId,
        string toolName,
        object args)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = JsonContent.Create(new
            {
                jsonrpc = "2.0",
                id = 2,
                method = "tools/call",
                @params = new
                {
                    name = toolName,
                    arguments = args
                }
            })
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Headers.Add(ServerConstants.McpSessionIdHeaderName, sessionId);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return resp;
    }

    private sealed class ManualTimeProvider(DateTimeOffset startUtc) : TimeProvider
    {
        private DateTimeOffset _now = startUtc;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class BlockingProxyClient(TaskCompletionSource started, TaskCompletionSource release) : IUpstreamProxyClient
    {
        public async Task<UpstreamDiscoveryResult> DiscoverToolsAsync(UpstreamTarget upstream, CancellationToken ct = default)
        {
            started.TrySetResult();
            await release.Task.WaitAsync(ct).ConfigureAwait(false);
            return new UpstreamDiscoveryResult(
                Reachable: true,
                ServerName: "racy",
                ServerVersion: "1.0.0",
                LatencyMs: 1,
                Tools: [new Tool { Name = "ghost_tool", InputSchema = JsonDocument.Parse("""{"type":"object"}""").RootElement.Clone() }],
                ErrorCode: null,
                Message: null);
        }

        public Task<CallToolResult> CallToolAsync(
            UpstreamTarget upstream,
            string upstreamToolName,
            IReadOnlyDictionary<string, JsonElement>? arguments,
            string profileSlug,
            CancellationToken ct = default) =>
            Task.FromResult(new CallToolResult { IsError = true });

        public Task InvalidateSessionAsync(string upstreamSlug, CancellationToken ct = default) => Task.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class V023Harness : IAsyncDisposable
    {
        private readonly string _tempDir;
        public WebApplication App { get; }
        public HttpClient PublicClient { get; }
        public HttpClient AdminClient { get; }
        private readonly string _adminCookieHeader;
        private readonly string _adminCsrfNonce;

        private V023Harness(
            string tempDir,
            WebApplication app,
            HttpClient publicClient,
            HttpClient adminClient,
            string adminCookieHeader,
            string adminCsrfNonce)
        {
            _tempDir = tempDir;
            App = app;
            PublicClient = publicClient;
            AdminClient = adminClient;
            _adminCookieHeader = adminCookieHeader;
            _adminCsrfNonce = adminCsrfNonce;
        }

        public static async Task<V023Harness> StartAsync(Action<MuaraOptions>? extraConfig = null)
        {
            var tempDir = Path.Combine(Path.GetTempPath(), "muara-v023-" + Guid.NewGuid().ToString("N")[..10]);
            Directory.CreateDirectory(tempDir);
            var hash = PassphraseHasher.Hash(OwnerPassphrase);

            var app = MuaraHostBuilder.Build(
                args: [],
                configureOverride: opts =>
                {
                    opts.DataDirectory = tempDir;
                    opts.Host.PublicBindAddress = "127.0.0.1";
                    opts.Host.PublicPort = 0;
                    opts.Host.AdminBindAddress = "127.0.0.1";
                    opts.Host.AdminPort = 0;
                    opts.Security.OwnerPassphraseHash = hash;
                    opts.Proxy.HealthProbeIntervalSeconds = 60;
                    extraConfig?.Invoke(opts);
                },
                enableEphemeralTestPorts: true,
                suppressDefaultLogging: true);

            await app.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
            var dbFactory = app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
            await OAuthClientBootstrap.EnsureDefaultClientAsync(dbFactory);
            await app.StartAsync();

            var boundPorts = app.Services.GetRequiredService<BoundPortsState>();
            var publicClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{boundPorts.PublicPort}")
            };
            var adminClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{boundPorts.AdminPort}")
            };

            var loginResp = await adminClient.PostAsJsonAsync("/admin/api/auth/login", new { passphrase = OwnerPassphrase });
            Assert.Equal(HttpStatusCode.OK, loginResp.StatusCode);
            var cookie = loginResp.Headers.GetValues("Set-Cookie").First().Split(';', 2)[0];
            var csrf = (await loginResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("csrfNonce").GetString()!;

            return new V023Harness(tempDir, app, publicClient, adminClient, cookie, csrf);
        }

        public async Task<HttpResponseMessage> SendAdminJsonAsync(HttpMethod method, string path, object? payload = null)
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

            return await AdminClient.SendAsync(req);
        }

        public async ValueTask DisposeAsync()
        {
            PublicClient.Dispose();
            AdminClient.Dispose();
            await App.StopAsync();
            await App.DisposeAsync();
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }

    private sealed class FakeMcpUpstreamHost : IAsyncDisposable
    {
        private readonly WebApplication _app;
        public string McpUrl { get; }

        private FakeMcpUpstreamHost(WebApplication app, string mcpUrl)
        {
            _app = app;
            McpUrl = mcpUrl;
        }

        public static async Task<FakeMcpUpstreamHost> StartAsync(
            string serverName,
            IReadOnlyList<Tool> tools,
            Func<string, IReadOnlyDictionary<string, JsonElement>?, CancellationToken, Task<CallToolResult>> onCall)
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
                .WithListToolsHandler((_, _) => ValueTask.FromResult(new ListToolsResult { Tools = [.. tools] }))
                .WithCallToolHandler(async (req, ct) =>
                {
                    var name = req.Params?.Name ?? string.Empty;
                    var args = req.Params?.Arguments is null ? null : (IReadOnlyDictionary<string, JsonElement>)req.Params.Arguments;
                    return await onCall(name, args, ct).ConfigureAwait(false);
                });

            var app = builder.Build();
            app.MapMcp("/mcp");
            await app.StartAsync();

            var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
            return new FakeMcpUpstreamHost(app, $"{address}/mcp");
        }

        public async ValueTask DisposeAsync()
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }
}
