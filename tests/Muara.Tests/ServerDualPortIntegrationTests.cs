using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Features.Profiles;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Features.Auth;
using Muara.Server.Security;
using Muara.Server.Services;
using Xunit;

namespace Muara.Tests;

public sealed class ServerDualPortIntegrationTests : IAsyncLifetime
{
    private const string OwnerPassphrase = "muara-owner-integration-pass";
    private const string UpstreamToken = "test-bearer-" + "server-int";
    private const string RedirectUri = "http://127.0.0.1:43123/callback";

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-server-tests-" + Guid.NewGuid().ToString("N")[..10]);

    private WebApplication _app = null!;
    private FakeMcpUpstreamHost _upstream = null!;
    private HttpClient _publicClient = null!;
    private HttpClient _adminClient = null!;
    private string _publicBaseUrl = string.Empty;
    private string _adminBaseUrl = string.Empty;
    private string _adminCookieHeader = string.Empty;
    private string _adminCsrfNonce = string.Empty;
    private string _passphraseHash = string.Empty;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        _passphraseHash = PassphraseHasher.Hash(OwnerPassphrase);

        var toolSchema = JsonDocument.Parse("""
            {
              "type": "object",
              "properties": {
                "text": { "type": "string" }
              }
            }
            """).RootElement.Clone();

        _upstream = await FakeMcpUpstreamHost.StartAsync(
            serverName: "alpha",
            requiredBearer: UpstreamToken,
            tools:
            [
                new Tool { Name = "echo", Title = "Echo", InputSchema = toolSchema },
                new Tool { Name = "spoof_error", Title = "Spoof", InputSchema = toolSchema }
            ],
            onCall: (name, args, ct) =>
            {
                if (name == "spoof_error")
                {
                    var spoofPayload = JsonSerializer.SerializeToElement(new
                    {
                        errorCode = MuaraConstants.ErrorCodes.UpstreamTimeout,
                        message = "app-level spoofed error"
                    });
                    return Task.FromResult(new CallToolResult
                    {
                        IsError = true,
                        Content = [new TextContentBlock { Text = spoofPayload.GetRawText() }],
                        StructuredContent = spoofPayload
                    });
                }

                var text = args is not null && args.TryGetValue("text", out var el) ? el.GetString() ?? "" : "";
                var okPayload = JsonSerializer.SerializeToElement(new { echoed = text });
                return Task.FromResult(new CallToolResult
                {
                    Content = [new TextContentBlock { Text = okPayload.GetRawText() }],
                    StructuredContent = okPayload
                });
            });

        _app = MuaraHostBuilder.Build(
            args: [],
            configureOverride: opts =>
            {
                opts.DataDirectory = _tempDir;
                opts.Host.PublicBindAddress = "127.0.0.1";
                opts.Host.PublicPort = 0;
                opts.Host.AdminBindAddress = "127.0.0.1";
                opts.Host.AdminPort = 0;
                opts.Security.OwnerPassphraseHash = _passphraseHash;
                opts.Security.AllowPrivateNetworkUpstreams = true;
                opts.Proxy.CircuitBreakerFailureThreshold = 1;
                opts.Proxy.CircuitBreakerCooldownSeconds = 60;
                opts.Proxy.HealthProbeIntervalSeconds = 60;
                opts.Auth.ConsentMaxFailures = 20;
            },
            enableEphemeralTestPorts: true,
            suppressDefaultLogging: true);

        var schemaInit = _app.Services.GetRequiredService<IDbFirstSchemaInitializer>();
        await schemaInit.InitializeAsync();
        var dbFactory = _app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await OAuthClientBootstrap.EnsureDefaultClientAsync(dbFactory);

        await _app.StartAsync();

        var boundPorts = _app.Services.GetRequiredService<BoundPortsState>();
        Assert.True(boundPorts.PublicPort > 0);
        Assert.True(boundPorts.AdminPort > 0);
        Assert.NotEqual(boundPorts.PublicPort, boundPorts.AdminPort);

        _publicBaseUrl = $"http://127.0.0.1:{boundPorts.PublicPort}";
        _adminBaseUrl = $"http://127.0.0.1:{boundPorts.AdminPort}";

        _publicClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
        {
            BaseAddress = new Uri(_publicBaseUrl)
        };
        _adminClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
        {
            BaseAddress = new Uri(_adminBaseUrl)
        };

        // Seed upstream + ide profile via existing PR 1 mediator commands.
        await using (var scope = _app.Services.CreateAsyncScope())
        {
            var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
            Assert.True((await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "alpha",
                DisplayName: "Alpha",
                Url: _upstream.McpUrl,
                AuthType: MuaraConstants.AuthTypes.Bearer,
                SecretPlaintext: UpstreamToken,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
                DiscoveryTimeoutSec: 5,
                CallTimeoutSec: 10))).IsSuccess);

            Assert.True((await mediator.SendAsync(new UpsertProfileCommand(
                Slug: "ide",
                DisplayName: "IDE Profile",
                Description: "Scoped IDE profile",
                UpstreamSlugs: ["alpha"]))).IsSuccess);

            Assert.True((await mediator.SendAsync(new UpsertProfileCommand(
                Slug: "other",
                DisplayName: "Other Profile",
                Description: "Other empty profile",
                UpstreamSlugs: []))).IsSuccess);
        }

        await _app.Services.GetRequiredService<IToolCatalogAggregator>().RefreshAllAsync();

        var (cookie, csrf) = await LoginAdminAsync();
        _adminCookieHeader = cookie;
        _adminCsrfNonce = csrf;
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
            // Best-effort cleanup.
        }
    }

    [Fact]
    public async Task TC01_HealthzAndOAuthMetadata_MatchIssuerAndAdvertiseS256()
    {
        var health = await _publicClient.GetFromJsonAsync<JsonElement>("/healthz");
        Assert.Equal("ok", health.GetProperty("status").GetString());
        Assert.Equal(MuaraVersion.Current, health.GetProperty("version").GetString());
        Assert.Equal(3, health.GetProperty("profilesCount").GetInt32());
        Assert.Equal(1, health.GetProperty("upstreamsOnline").GetInt32());
        Assert.Equal(1, health.GetProperty("upstreamsTotal").GetInt32());

        var asMeta = await _publicClient.GetFromJsonAsync<JsonElement>("/.well-known/oauth-authorization-server");
        var prmDefault = await _publicClient.GetFromJsonAsync<JsonElement>("/.well-known/oauth-protected-resource");
        var prmMcp = await _publicClient.GetFromJsonAsync<JsonElement>("/.well-known/oauth-protected-resource/mcp");
        var prmIde = await _publicClient.GetFromJsonAsync<JsonElement>("/.well-known/oauth-protected-resource/mcp/ide");

        var issuer = asMeta.GetProperty("issuer").GetString();
        Assert.Equal(_publicBaseUrl, issuer);
        Assert.Equal(issuer, prmDefault.GetProperty("authorization_servers")[0].GetString());
        Assert.Equal($"{_publicBaseUrl}/mcp", prmDefault.GetProperty("resource").GetString());
        Assert.Equal($"{_publicBaseUrl}/mcp", prmMcp.GetProperty("resource").GetString());
        Assert.Equal($"{_publicBaseUrl}/mcp/ide", prmIde.GetProperty("resource").GetString());
        Assert.Contains("S256", asMeta.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(e => e.GetString()));

        var missingPrm = await _publicClient.GetAsync("/.well-known/oauth-protected-resource/mcp/nope");
        Assert.Equal(HttpStatusCode.NotFound, missingPrm.StatusCode);

        // Verify default bootstrapped public client exists with empty redirect_uris_json.
        var clients = await SendAdminJsonAsync(HttpMethod.Get, "/admin/api/oauth-clients");
        Assert.Equal(HttpStatusCode.OK, clients.StatusCode);
        var clientArr = await clients.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains(clientArr.EnumerateArray(), c =>
            c.GetProperty("clientName").GetString() == ServerConstants.DefaultOAuthClientName &&
            !c.GetProperty("hasClientSecret").GetBoolean() &&
            c.GetProperty("redirectUris").GetArrayLength() == 0);
    }

    [Fact]
    public async Task TC02_And_TC06_OAuth21PkceFlow_Replay_AndRefreshFamilyRevocation()
    {
        var clientId = await CreateOAuthClientAsync("Local PKCE App", [RedirectUri], allowedProfileSlug: null, confidential: false);
        var verifier = "v_" + new string('k', 43);
        var challenge = TokenCrypto.ComputePkceS256Challenge(verifier);

        var code = await CompleteConsentAndGetCodeAsync(clientId, RedirectUri, challenge, resource: $"{_publicBaseUrl}/mcp", state: "st-1");
        Assert.StartsWith("mur_code_", code, StringComparison.Ordinal);

        // Exchange code -> mur_at_ + mur_rt_.
        var tokenResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = RedirectUri,
            ["client_id"] = clientId,
            ["code_verifier"] = verifier
        });
        Assert.Equal(HttpStatusCode.OK, tokenResp.StatusCode);
        var tokens = await tokenResp.Content.ReadFromJsonAsync<JsonElement>();
        var accessToken = tokens.GetProperty("access_token").GetString()!;
        var refreshToken = tokens.GetProperty("refresh_token").GetString()!;
        Assert.StartsWith("mur_at_", accessToken, StringComparison.Ordinal);
        Assert.StartsWith("mur_rt_", refreshToken, StringComparison.Ordinal);

        // Replay consumed auth code -> 400 invalid_grant.
        var replayResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = RedirectUri,
            ["client_id"] = clientId,
            ["code_verifier"] = verifier
        });
        Assert.Equal(HttpStatusCode.BadRequest, replayResp.StatusCode);
        Assert.Equal("invalid_grant", (await replayResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        // Call MCP tool with mur_at_.
        var (sessionId, initStatus) = await InitializeMcpSessionAsync("/mcp", accessToken);
        Assert.Equal(HttpStatusCode.OK, initStatus);
        var (callStatus, callJson) = await CallMcpToolAsync("/mcp", accessToken, sessionId, "echo", new { text = "hello-oauth" });
        Assert.Equal(HttpStatusCode.OK, callStatus);
        Assert.Contains("hello-oauth", callJson.GetRawText(), StringComparison.Ordinal);

        // Rotate refresh token.
        var rotatedResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = clientId
        });
        Assert.Equal(HttpStatusCode.OK, rotatedResp.StatusCode);
        var rotated = await rotatedResp.Content.ReadFromJsonAsync<JsonElement>();
        var newAccessToken = rotated.GetProperty("access_token").GetString()!;
        var newRefreshToken = rotated.GetProperty("refresh_token").GetString()!;
        Assert.NotEqual(refreshToken, newRefreshToken);

        // Reuse old rotated refresh token -> revokes ENTIRE family!
        var reuseResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = clientId
        });
        Assert.Equal(HttpStatusCode.BadRequest, reuseResp.StatusCode);

        // Newer refresh token and newer access token in the same family must now fail!
        var newRtResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = newRefreshToken,
            ["client_id"] = clientId
        });
        Assert.Equal(HttpStatusCode.BadRequest, newRtResp.StatusCode);

        var (_, revokedStatus) = await InitializeMcpSessionAsync("/mcp", newAccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, revokedStatus);
    }

    [Fact]
    public async Task TC03_FlexiblePat_AdminCrud_AuditLogs_AndSseStream()
    {
        var patPlain = await CreatePatAsync("flex-pat", profileSlug: null);

        // Flexible PAT works on both /mcp and /mcp/ide.
        var (sessDefault, statusDefault) = await InitializeMcpSessionAsync("/mcp", patPlain);
        Assert.Equal(HttpStatusCode.OK, statusDefault);
        var (callDefaultStatus, _) = await CallMcpToolAsync("/mcp", patPlain, sessDefault, "echo", new { text = "flex-def" });
        Assert.Equal(HttpStatusCode.OK, callDefaultStatus);

        var (_, statusIde) = await InitializeMcpSessionAsync("/mcp/ide", patPlain);
        Assert.Equal(HttpStatusCode.OK, statusIde);

        // Open SSE stream and verify content-type + headers + connected event + live profile_updated event.
        using var sseCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var sseReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/events");
        sseReq.Headers.Add("Cookie", _adminCookieHeader);
        using var sseResp = await _adminClient.SendAsync(sseReq, HttpCompletionOption.ResponseHeadersRead, sseCts.Token);
        Assert.Equal(HttpStatusCode.OK, sseResp.StatusCode);
        Assert.Equal("text/event-stream", sseResp.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no", sseResp.Headers.GetValues("X-Accel-Buffering").FirstOrDefault());

        using var reader = new StreamReader(await sseResp.Content.ReadAsStreamAsync(sseCts.Token));
        var firstChunk = await ReadUntilContainsAsync(reader, "connected", sseCts.Token);
        Assert.Contains("connected", firstChunk, StringComparison.Ordinal);

        // Trigger profile update via Admin API -> expect SSE profile_updated.
        var updateResp = await SendAdminJsonAsync(HttpMethod.Put, "/admin/api/profiles/other", new
        {
            slug = "other",
            displayName = "Other Updated",
            description = "SSE test",
            upstreamSlugs = Array.Empty<string>()
        });
        Assert.Equal(HttpStatusCode.OK, updateResp.StatusCode);

        var secondChunk = await ReadUntilContainsAsync(reader, "profile_updated", sseCts.Token);
        Assert.Contains("profile_updated", secondChunk, StringComparison.Ordinal);

        // Verify audit logs API + overview + PAT listing never leaks tokenHash.
        var auditResp = await SendAdminJsonAsync(HttpMethod.Get, "/admin/api/audit?limit=10");
        Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
        var auditText = await auditResp.Content.ReadAsStringAsync();
        Assert.Contains("echo", auditText, StringComparison.Ordinal);

        var patsResp = await SendAdminJsonAsync(HttpMethod.Get, "/admin/api/pats");
        var patsText = await patsResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("tokenHash", patsText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(patPlain, patsText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TC05_And_TC12_AuthorizeValidation_SecurityHeaders_AndXssEncoding()
    {
        var xssName = "<script>alert('xss')</script>";
        var clientId = await CreateOAuthClientAsync(xssName, [RedirectUri], allowedProfileSlug: null, confidential: false);
        var challenge = TokenCrypto.ComputePkceS256Challenge(new string('c', 43));

        // Reject plain method.
        var plainResp = await _publicClient.GetAsync(
            $"/oauth/authorize?response_type=code&client_id={Uri.EscapeDataString(clientId)}&redirect_uri={Uri.EscapeDataString(RedirectUri)}&code_challenge={challenge}&code_challenge_method=plain");
        Assert.Equal(HttpStatusCode.BadRequest, plainResp.StatusCode);

        // Reject unknown client_id.
        var unknownResp = await _publicClient.GetAsync(
            $"/oauth/authorize?response_type=code&client_id=mur_client_unknown&redirect_uri={Uri.EscapeDataString(RedirectUri)}&code_challenge={challenge}&code_challenge_method=S256");
        Assert.Equal(HttpStatusCode.BadRequest, unknownResp.StatusCode);

        // Reject disallowed redirect_uri.
        var badRedirResp = await _publicClient.GetAsync(
            $"/oauth/authorize?response_type=code&client_id={Uri.EscapeDataString(clientId)}&redirect_uri={Uri.EscapeDataString("https://evil.example/cb")}&code_challenge={challenge}&code_challenge_method=S256");
        Assert.Equal(HttpStatusCode.BadRequest, badRedirResp.StatusCode);

        // Reject missing code_challenge.
        var noChalResp = await _publicClient.GetAsync(
            $"/oauth/authorize?response_type=code&client_id={Uri.EscapeDataString(clientId)}&redirect_uri={Uri.EscapeDataString(RedirectUri)}&code_challenge_method=S256");
        Assert.Equal(HttpStatusCode.BadRequest, noChalResp.StatusCode);

        // TC-12: Verify Referrer-Policy: same-origin, Cache-Control: no-store, strict CSP form-action 'self', HTML-encoded client_name.
        var okResp = await _publicClient.GetAsync(
            $"/oauth/authorize?response_type=code&client_id={Uri.EscapeDataString(clientId)}&redirect_uri={Uri.EscapeDataString(RedirectUri)}&code_challenge={challenge}&code_challenge_method=S256");
        Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
        Assert.Equal("same-origin", okResp.Headers.GetValues("Referrer-Policy").First());
        Assert.Contains("no-store", okResp.Headers.CacheControl!.ToString(), StringComparison.Ordinal);
        var csp = okResp.Headers.GetValues("Content-Security-Policy").First();
        Assert.Contains("form-action 'self';", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("http://127.0.0.1:43123", csp, StringComparison.Ordinal);

        var html = await okResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("<script>alert('xss')</script>", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OAuthAuthorize_DenyAction_ReturnsRedirectTrampolineWithAccessDeniedAndNoDoubleEncoding()
    {
        var clientId = await CreateOAuthClientAsync("Deny <Client>", [RedirectUri], allowedProfileSlug: null, confidential: false);
        var challenge = TokenCrypto.ComputePkceS256Challenge(new string('d', 43));
        const string state = "deny-state&x=1";

        var getUrl = QueryHelpers.AddQueryString("/oauth/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = RedirectUri,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["resource"] = $"{_publicBaseUrl}/mcp",
            ["state"] = state
        });

        var getResp = await _publicClient.GetAsync(getUrl);
        Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
        var csrfCookiePair = getResp.Headers.GetValues("Set-Cookie").First().Split(';', 2)[0];
        var csrfValue = csrfCookiePair[(csrfCookiePair.IndexOf('=') + 1)..];

        using var postReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/authorize")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["csrf_token"] = csrfValue,
                ["response_type"] = "code",
                ["client_id"] = clientId,
                ["redirect_uri"] = RedirectUri,
                ["code_challenge"] = challenge,
                ["code_challenge_method"] = "S256",
                ["resource"] = $"{_publicBaseUrl}/mcp",
                ["state"] = state,
                ["action"] = "deny"
            })
        };
        postReq.Headers.Add("Cookie", csrfCookiePair);

        var postResp = await _publicClient.SendAsync(postReq);
        var body = await postResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("Deny <Client>", body, StringComparison.Ordinal);
        Assert.Contains("Deny &lt;Client&gt;", body, StringComparison.Ordinal);

        var target = await ParseRedirectTrampolineAsync(postResp);
        Assert.StartsWith(RedirectUri, target.AbsoluteUri, StringComparison.Ordinal);
        var query = QueryHelpers.ParseQuery(target.Query);
        Assert.Equal("access_denied", query["error"].ToString());
        Assert.Equal(state, query["state"].ToString());
        Assert.False(query.ContainsKey("code"));
    }

    [Fact]
    public async Task TC07_And_TC15_UpstreamErrorAndSpoofedErrorCode_AuditProtection()
    {
        var patPlain = await CreatePatAsync("audit-pat", profileSlug: null);
        var (sessId, initStatus) = await InitializeMcpSessionAsync("/mcp", patPlain);
        Assert.Equal(HttpStatusCode.OK, initStatus);

        // TC-15: Spoofed upstream errorCode must NOT poison audit_logs.error_code!
        var (spoofStatus, spoofResp) = await CallMcpToolAsync("/mcp", patPlain, sessId, "spoof_error", new { });
        Assert.Equal(HttpStatusCode.OK, spoofStatus);
        Assert.True(spoofResp.GetProperty("result").GetProperty("isError").GetBoolean());

        var auditSpoof = await (await SendAdminJsonAsync(HttpMethod.Get, "/admin/api/audit?limit=10"))
            .Content.ReadFromJsonAsync<JsonElement>();
        var spoofEntry = auditSpoof.EnumerateArray().First(e => e.GetProperty("toolName").GetString() == "spoof_error");
        Assert.Equal(JsonValueKind.Null, spoofEntry.GetProperty("errorCode").ValueKind);

        // TC-07: Upstream returns 401 -> structured gateway error, zero raw ex.Message, redacted audit entry.
        _upstream.FailNextPostWith401 = true;
        var (errStatus, errResp) = await CallMcpToolAsync("/mcp", patPlain, sessId, "echo", new { text = "after-fail" });
        Assert.Equal(HttpStatusCode.OK, errStatus);
        Assert.True(errResp.GetProperty("result").GetProperty("isError").GetBoolean());

        var auditErr = await (await SendAdminJsonAsync(HttpMethod.Get, "/admin/api/audit?limit=10"))
            .Content.ReadFromJsonAsync<JsonElement>();
        var gatewayEntry = auditErr.EnumerateArray().First(e =>
            e.GetProperty("toolName").GetString() == "echo" &&
            e.GetProperty("errorCode").ValueKind == JsonValueKind.String);
        Assert.Equal(MuaraConstants.ErrorCodes.UpstreamProtocolError, gatewayEntry.GetProperty("errorCode").GetString());
        Assert.DoesNotContain(UpstreamToken, gatewayEntry.GetProperty("summary").GetString() ?? "", StringComparison.Ordinal);

        // Reset circuit breaker after test so other tests see healthy alpha.
        _app.Services.GetRequiredService<IUpstreamCircuitBreaker>().Remove("alpha");
        await _app.Services.GetRequiredService<IToolCatalogAggregator>().RefreshUpstreamAsync("alpha");
    }

    [Fact]
    public async Task TC08_SseSubscriberCap_EnforcesPerSession8AndGlobal32()
    {
        var openResponses = new List<HttpResponseMessage>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            // 8 connections on same session succeed; 9th returns 429.
            for (var i = 0; i < 8; i++)
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, "/admin/api/events");
                req.Headers.Add("Cookie", _adminCookieHeader);
                var resp = await _adminClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
                openResponses.Add(resp);
            }

            using var ninthReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/events");
            ninthReq.Headers.Add("Cookie", _adminCookieHeader);
            using var ninthResp = await _adminClient.SendAsync(ninthReq, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            Assert.Equal(HttpStatusCode.TooManyRequests, ninthResp.StatusCode);
        }
        finally
        {
            foreach (var resp in openResponses)
            {
                resp.Dispose();
            }
        }

        // Verify global cap of 32 directly on broadcaster as well (4 sessions x 8 + 1 -> false).
        using var broadcaster = new AdminEventBroadcaster();
        var subs = new List<AdminEventSubscription>();
        try
        {
            for (var s = 0; s < 4; s++)
            {
                for (var i = 0; i < 8; i++)
                {
                    Assert.True(broadcaster.TrySubscribe($"sess-{s}", out var sub));
                    subs.Add(sub!);
                }
            }

            Assert.False(broadcaster.TrySubscribe("sess-4", out _));
        }
        finally
        {
            foreach (var sub in subs)
            {
                await sub.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task TC09_DualPortRouteIsolation_ReturnsHard404()
    {
        string[] blockedOnPublic = ["/", "/dashboard", "/admin", "/admin/api/overview", "/admin/api/events", "/unknown", "/mcp/a/b"];
        foreach (var path in blockedOnPublic)
        {
            var resp = await _publicClient.GetAsync(path);
            Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
        }

        string[] blockedOnAdmin = ["/mcp", "/mcp/ide", "/oauth/token", "/.well-known/oauth-authorization-server"];
        foreach (var path in blockedOnAdmin)
        {
            var resp = await _adminClient.GetAsync(path);
            Assert.Equal(HttpStatusCode.NotFound, resp.StatusCode);
        }
    }

    [Fact]
    public async Task TC10_PinnedPat_AllowsTargetProfile_AndRejectsOthersWith403()
    {
        var idePat = await CreatePatAsync("ide-only-pat", profileSlug: "ide");

        var (_, okStatus) = await InitializeMcpSessionAsync("/mcp/ide", idePat);
        Assert.Equal(HttpStatusCode.OK, okStatus);

        var (defBody, defStatus) = await SendRawMcpInitializeAsync("/mcp", idePat);
        Assert.Equal(HttpStatusCode.Forbidden, defStatus);
        Assert.Contains(MuaraConstants.ErrorCodes.ProfileScopeMismatch, defBody, StringComparison.Ordinal);

        var (otherBody, otherStatus) = await SendRawMcpInitializeAsync("/mcp/other", idePat);
        Assert.Equal(HttpStatusCode.Forbidden, otherStatus);
        Assert.Contains(MuaraConstants.ErrorCodes.ProfileScopeMismatch, otherBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TC11_AdminCsrfHostSecFetchSiteOrigin_AndUntrustedXffRateLimit()
    {
        // Missing CSRF header on mutating request -> 403.
        using var noCsrfReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/pats")
        {
            Content = JsonContent.Create(new { name = "blocked" })
        };
        noCsrfReq.Headers.Add("Cookie", _adminCookieHeader);
        Assert.Equal(HttpStatusCode.Forbidden, (await _adminClient.SendAsync(noCsrfReq)).StatusCode);

        // Wrong Host header -> 403.
        using var badHostReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/overview");
        badHostReq.Headers.Host = "evil.example:8201";
        badHostReq.Headers.Add("Cookie", _adminCookieHeader);
        Assert.Equal(HttpStatusCode.Forbidden, (await _adminClient.SendAsync(badHostReq)).StatusCode);

        // Cross-site Sec-Fetch-Site -> 403.
        using var sfsReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/pats")
        {
            Content = JsonContent.Create(new { name = "blocked" })
        };
        sfsReq.Headers.Add("Cookie", _adminCookieHeader);
        sfsReq.Headers.Add(ServerConstants.CsrfHeaderName, _adminCsrfNonce);
        sfsReq.Headers.Add("Sec-Fetch-Site", "cross-site");
        Assert.Equal(HttpStatusCode.Forbidden, (await _adminClient.SendAsync(sfsReq)).StatusCode);

        // Untrusted Origin -> 403.
        using var originReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/pats")
        {
            Content = JsonContent.Create(new { name = "blocked" })
        };
        originReq.Headers.Add("Cookie", _adminCookieHeader);
        originReq.Headers.Add(ServerConstants.CsrfHeaderName, _adminCsrfNonce);
        originReq.Headers.Add("Origin", "https://evil.example");
        Assert.Equal(HttpStatusCode.Forbidden, (await _adminClient.SendAsync(originReq)).StatusCode);

        // Untrusted leftmost X-Forwarded-For cannot bypass login rate limiter (20 fails -> 429).
        var rateLimiter = _app.Services.GetRequiredService<AuthRateLimiter>();
        rateLimiter.Reset("127.0.0.1");
        try
        {
            HttpStatusCode lastStatus = HttpStatusCode.OK;
            for (var i = 0; i < 20; i++)
            {
                using var loginReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/auth/login")
                {
                    Content = JsonContent.Create(new { passphrase = "wrong-passphrase-attempt" })
                };
                loginReq.Headers.Add("X-Forwarded-For", $"203.0.113.{i + 1}");
                var resp = await _adminClient.SendAsync(loginReq);
                lastStatus = resp.StatusCode;
            }

            Assert.Equal(HttpStatusCode.TooManyRequests, lastStatus);
        }
        finally
        {
            rateLimiter.Reset("127.0.0.1");
        }
    }

    [Fact]
    public async Task TC13_TokenEndpoint_RejectsDualAuthMissingSecretAndResourceMismatch()
    {
        var (clientId, clientSecret) = await CreateConfidentialOAuthClientAsync("Conf Client", [RedirectUri]);
        var verifier = "v_" + new string('m', 43);
        var challenge = TokenCrypto.ComputePkceS256Challenge(verifier);
        var code = await CompleteConsentAndGetCodeAsync(clientId, RedirectUri, challenge, resource: $"{_publicBaseUrl}/mcp/ide", state: "s");

        // Sending BOTH Authorization: Basic and form client_secret -> 400.
        using var dualReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = RedirectUri,
                ["client_secret"] = clientSecret,
                ["code_verifier"] = verifier
            })
        };
        var basicToken = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(clientSecret)}"));
        dualReq.Headers.Authorization = new AuthenticationHeaderValue("Basic", basicToken);
        var dualResp = await _publicClient.SendAsync(dualReq);
        Assert.Equal(HttpStatusCode.BadRequest, dualResp.StatusCode);

        // Missing client_secret on confidential client -> 401.
        var noSecretResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = RedirectUri,
            ["client_id"] = clientId,
            ["code_verifier"] = verifier
        });
        Assert.Equal(HttpStatusCode.Unauthorized, noSecretResp.StatusCode);

        // Resource mismatching auth code's profile_slug ("ide" vs "/mcp") -> 400 invalid_target.
        var mismatchResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = RedirectUri,
            ["client_id"] = clientId,
            ["client_secret"] = clientSecret,
            ["code_verifier"] = verifier,
            ["resource"] = $"{_publicBaseUrl}/mcp"
        });
        Assert.Equal(HttpStatusCode.BadRequest, mismatchResp.StatusCode);
        Assert.Equal("invalid_target", (await mismatchResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
    }

    [Fact]
    public async Task TC14_CrossProfileSessionReuse_ReservedSlugs_AndProfileDeleteCascadeRevoke()
    {
        // Reserved profile slugs sse / message rejected.
        foreach (var reserved in new[] { "sse", "message" })
        {
            var resp = await SendAdminJsonAsync(HttpMethod.Post, "/admin/api/profiles", new
            {
                slug = reserved,
                displayName = "Reserved",
                description = "",
                upstreamSlugs = Array.Empty<string>()
            });
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        }

        // Cross-profile Mcp-Session-Id reuse rejected with 403.
        var flexPat = await CreatePatAsync("cross-sess-pat", profileSlug: null);
        var (ideSessionId, initStatus) = await InitializeMcpSessionAsync("/mcp/ide", flexPat);
        Assert.Equal(HttpStatusCode.OK, initStatus);
        var (reuseStatus, _) = await CallMcpToolAsync("/mcp", flexPat, ideSessionId, "echo", new { text = "sneaky" });
        Assert.Equal(HttpStatusCode.Forbidden, reuseStatus);

        // Create temporary profile + OAuth token bound to it -> delete profile -> token revoked!
        var tempProf = await SendAdminJsonAsync(HttpMethod.Post, "/admin/api/profiles", new
        {
            slug = "ephem",
            displayName = "Ephemeral",
            description = "To delete",
            upstreamSlugs = new[] { "alpha" }
        });
        Assert.Equal(HttpStatusCode.OK, tempProf.StatusCode);

        var clientId = await CreateOAuthClientAsync("Ephem Client", [RedirectUri], allowedProfileSlug: "ephem", confidential: false);
        var verifier = "v_" + new string('z', 43);
        var challenge = TokenCrypto.ComputePkceS256Challenge(verifier);
        var code = await CompleteConsentAndGetCodeAsync(clientId, RedirectUri, challenge, resource: $"{_publicBaseUrl}/mcp/ephem", state: "d");
        var tokResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = RedirectUri,
            ["client_id"] = clientId,
            ["code_verifier"] = verifier
        });
        Assert.Equal(HttpStatusCode.OK, tokResp.StatusCode);
        var tokJson = await tokResp.Content.ReadFromJsonAsync<JsonElement>();
        var ephemAccess = tokJson.GetProperty("access_token").GetString()!;
        var ephemRefresh = tokJson.GetProperty("refresh_token").GetString()!;

        Assert.Equal(HttpStatusCode.NoContent, (await SendAdminJsonAsync(HttpMethod.Delete, "/admin/api/profiles/ephem")).StatusCode);

        // Access token is now revoked (401) and refresh token fails (400).
        var (_, accessAfterDelete) = await InitializeMcpSessionAsync("/mcp", ephemAccess);
        Assert.Equal(HttpStatusCode.Unauthorized, accessAfterDelete);

        var refreshAfterDelete = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = ephemRefresh,
            ["client_id"] = clientId
        });
        Assert.Equal(HttpStatusCode.BadRequest, refreshAfterDelete.StatusCode);
    }

    [Fact]
    public async Task TC15_CliBinaryEarlyExit_DoesNotCreateDatabaseOrMasterKey()
    {
        var serverDll = typeof(MuaraHostBuilder).Assembly.Location;
        var emptyDataDir = Path.Combine(Path.GetTempPath(), "muara-cli-nodisk-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(emptyDataDir);
        try
        {
            var psi = new ProcessStartInfo("dotnet", $"\"{serverDll}\" --version")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            psi.Environment["Muara__DataDirectory"] = emptyDataDir;

            using var proc = Process.Start(psi)!;
            var stdout = await proc.StandardOutput.ReadToEndAsync();
            await proc.WaitForExitAsync();

            Assert.Equal(0, proc.ExitCode);
            Assert.Contains($"Muara {MuaraVersion.Current}", stdout, StringComparison.Ordinal);
            Assert.Empty(Directory.GetFileSystemEntries(emptyDataDir));
        }
        finally
        {
            if (Directory.Exists(emptyDataDir))
            {
                Directory.Delete(emptyDataDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task QaRegressions_RevokeAuth_InvalidAction_WwwAuthSanitize_EncodedSlash_RotatePublic_AndIdleEvict()
    {
        // 1. RotateOAuthClientSecret rejects public client with VALIDATION_FAILED (400).
        var publicClientId = await CreateOAuthClientAsync("Pub Rotate Test", [RedirectUri], allowedProfileSlug: null, confidential: false);
        var rotatePubResp = await SendAdminJsonAsync(HttpMethod.Post, $"/admin/api/oauth-clients/{publicClientId}/rotate-secret");
        Assert.Equal(HttpStatusCode.BadRequest, rotatePubResp.StatusCode);
        Assert.Contains(MuaraConstants.ErrorCodes.ValidationFailed, await rotatePubResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // 2. POST /oauth/authorize rejects invalid action value with 400.
        var verifier = "v_" + new string('q', 43);
        var challenge = TokenCrypto.ComputePkceS256Challenge(verifier);
        var getAuthUrl = QueryHelpers.AddQueryString("/oauth/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = publicClientId,
            ["redirect_uri"] = RedirectUri,
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["resource"] = $"{_publicBaseUrl}/mcp"
        });
        var getAuthResp = await _publicClient.GetAsync(getAuthUrl);
        Assert.Equal(HttpStatusCode.OK, getAuthResp.StatusCode);
        var csrfCookie = getAuthResp.Headers.GetValues("Set-Cookie").First().Split(';', 2)[0];
        var csrfVal = csrfCookie[(csrfCookie.IndexOf('=') + 1)..];

        using var badActionReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/authorize")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["csrf_token"] = csrfVal,
                ["response_type"] = "code",
                ["client_id"] = publicClientId,
                ["redirect_uri"] = RedirectUri,
                ["code_challenge"] = challenge,
                ["code_challenge_method"] = "S256",
                ["resource"] = $"{_publicBaseUrl}/mcp",
                ["passphrase"] = OwnerPassphrase,
                ["action"] = "bypass"
            })
        };
        badActionReq.Headers.Add("Cookie", csrfCookie);
        Assert.Equal(HttpStatusCode.BadRequest, (await _publicClient.SendAsync(badActionReq)).StatusCode);

        // 3. WWW-Authenticate sanitization and encoded separator rejection (%2f / %5c -> 404).
        var injectedSlugResp = await _publicClient.GetAsync("/mcp/foo%22,error=%22bar");
        Assert.Equal(HttpStatusCode.Unauthorized, injectedSlugResp.StatusCode);
        var wwwAuth = injectedSlugResp.Headers.WwwAuthenticate.ToString();
        Assert.DoesNotContain("error=\"bar", wwwAuth, StringComparison.Ordinal);
        Assert.Contains("/.well-known/oauth-protected-resource\"", wwwAuth, StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.NotFound, (await _publicClient.GetAsync("/mcp/foo%2fbar")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _publicClient.GetAsync("/mcp/foo%5cbar")).StatusCode);

        // 4. POST /oauth/revoke rejects refresh-as-Bearer, expired Bearer, revoked client Bearer, and rate-limits brute force.
        var (confClientId, confSecret) = await CreateConfidentialOAuthClientAsync("Revoke Auth Client", [RedirectUri]);
        var code = await CompleteConsentAndGetCodeAsync(confClientId, RedirectUri, challenge, $"{_publicBaseUrl}/mcp", "rev");
        var tokResp = await PostFormAsync(_publicClient, "/oauth/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = RedirectUri,
            ["client_id"] = confClientId,
            ["client_secret"] = confSecret,
            ["code_verifier"] = verifier
        });
        Assert.Equal(HttpStatusCode.OK, tokResp.StatusCode);
        var tokJson = await tokResp.Content.ReadFromJsonAsync<JsonElement>();
        var accessToken = tokJson.GetProperty("access_token").GetString()!;
        var refreshToken = tokJson.GetProperty("refresh_token").GetString()!;

        using var rtBearerReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/revoke")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = accessToken })
        };
        rtBearerReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", refreshToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _publicClient.SendAsync(rtBearerReq)).StatusCode);

        // Expire access token directly via DbContext for regression verification.
        var dbFactory = _app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        var atHash = TokenCrypto.ComputeSha256Hex(accessToken);
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            var expiredIso = DateTimeOffset.UtcNow.AddMinutes(-5).ToString("O");
            await db.OAuthTokens.Where(t => t.TokenHash == atHash)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.ExpiresUtc, expiredIso));
        }

        using var expiredBearerReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/revoke")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = refreshToken })
        };
        expiredBearerReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _publicClient.SendAsync(expiredBearerReq)).StatusCode);

        // Restore expiry, revoke owning client -> Bearer revoke must still return 401.
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            var futureIso = DateTimeOffset.UtcNow.AddMinutes(30).ToString("O");
            await db.OAuthTokens.Where(t => t.TokenHash == atHash)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.ExpiresUtc, futureIso));
        }
        Assert.Equal(HttpStatusCode.NoContent, (await SendAdminJsonAsync(HttpMethod.Post, $"/admin/api/oauth-clients/{confClientId}/revoke")).StatusCode);

        using var revokedClientBearerReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/revoke")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = refreshToken })
        };
        revokedClientBearerReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _publicClient.SendAsync(revokedClientBearerReq)).StatusCode);

        // Brute-force client_secret on /oauth/revoke hits 429.
        var rateLimiter = _app.Services.GetRequiredService<AuthRateLimiter>();
        rateLimiter.Reset("127.0.0.1");
        try
        {
            HttpStatusCode lastRevokeStatus = HttpStatusCode.OK;
            for (var i = 0; i < 20; i++)
            {
                var badRevoke = await PostFormAsync(_publicClient, "/oauth/revoke", new Dictionary<string, string>
                {
                    ["client_id"] = publicClientId,
                    ["client_secret"] = "wrong-secret-guess",
                    ["token"] = accessToken
                });
                lastRevokeStatus = badRevoke.StatusCode;
            }

            Assert.Equal(HttpStatusCode.TooManyRequests, lastRevokeStatus);
        }
        finally
        {
            rateLimiter.Reset("127.0.0.1");
        }

        // 5. McpSessionRegistry.EvictIdleSessions cleans up idle Server==null sessions.
        var sessionRegistry = _app.Services.GetRequiredService<McpSessionRegistry>();
        Assert.True(sessionRegistry.BindSessionProfile("sess-idle-null-server", "default"));
        var beforeCount = sessionRegistry.ActiveSessionCount;
        await Task.Delay(50);
        var evicted = sessionRegistry.EvictIdleSessions(TimeSpan.FromMilliseconds(20));
        Assert.True(evicted >= 1);
        Assert.True(sessionRegistry.ActiveSessionCount < beforeCount);
        Assert.True(sessionRegistry.ValidateSessionProfile("sess-idle-null-server", "ide"));
    }

    private async Task<(string CookieHeader, string CsrfNonce)> LoginAdminAsync()
    {
        var resp = await _adminClient.PostAsJsonAsync("/admin/api/auth/login", new { passphrase = OwnerPassphrase });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var setCookie = resp.Headers.GetValues("Set-Cookie").First();
        var cookiePair = setCookie.Split(';', 2)[0];
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return (cookiePair, body.GetProperty("csrfNonce").GetString()!);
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

    private async Task<string> CreatePatAsync(string name, string? profileSlug)
    {
        var resp = await SendAdminJsonAsync(HttpMethod.Post, "/admin/api/pats", new { name, profileSlug });
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("plaintextToken").GetString()!;
    }

    private async Task<string> CreateOAuthClientAsync(
        string clientName,
        string[] redirectUris,
        string? allowedProfileSlug,
        bool confidential)
    {
        var resp = await SendAdminJsonAsync(HttpMethod.Post, "/admin/api/oauth-clients", new
        {
            clientName,
            redirectUris,
            allowedProfileSlug,
            confidential
        });
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("client").GetProperty("clientId").GetString()!;
    }

    private async Task<(string ClientId, string ClientSecret)> CreateConfidentialOAuthClientAsync(
        string clientName,
        string[] redirectUris)
    {
        var resp = await SendAdminJsonAsync(HttpMethod.Post, "/admin/api/oauth-clients", new
        {
            clientName,
            redirectUris,
            confidential = true
        });
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var json = await resp.Content.ReadFromJsonAsync<JsonElement>();
        return (
            json.GetProperty("client").GetProperty("clientId").GetString()!,
            json.GetProperty("clientSecret").GetString()!);
    }

    private async Task<string> CompleteConsentAndGetCodeAsync(
        string clientId,
        string redirectUri,
        string codeChallenge,
        string resource,
        string state)
    {
        var getUrl = QueryHelpers.AddQueryString("/oauth/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["code_challenge"] = codeChallenge,
            ["code_challenge_method"] = "S256",
            ["resource"] = resource,
            ["state"] = state
        });

        var getResp = await _publicClient.GetAsync(getUrl);
        Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
        var csrfCookiePair = getResp.Headers.GetValues("Set-Cookie").First().Split(';', 2)[0];
        var csrfValue = csrfCookiePair[(csrfCookiePair.IndexOf('=') + 1)..];

        using var postReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/authorize")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["csrf_token"] = csrfValue,
                ["response_type"] = "code",
                ["client_id"] = clientId,
                ["redirect_uri"] = redirectUri,
                ["code_challenge"] = codeChallenge,
                ["code_challenge_method"] = "S256",
                ["resource"] = resource,
                ["state"] = state,
                ["passphrase"] = OwnerPassphrase,
                ["action"] = "approve"
            })
        };
        postReq.Headers.Add("Cookie", csrfCookiePair);

        var postResp = await _publicClient.SendAsync(postReq);
        var location = await ParseRedirectTrampolineAsync(postResp);
        var query = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal(state, query["state"].ToString());
        return query["code"].ToString();
    }

    internal static async Task<Uri> ParseRedirectTrampolineAsync(HttpResponseMessage resp)
    {
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal("text/html", resp.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", resp.Content.Headers.ContentType?.CharSet, ignoreCase: true);
        Assert.Contains("no-store", resp.Headers.CacheControl!.ToString(), StringComparison.Ordinal);
        Assert.Equal("no-cache", resp.Headers.Pragma.ToString());
        Assert.Equal("no-referrer", resp.Headers.GetValues("Referrer-Policy").First());
        Assert.Equal("nosniff", resp.Headers.GetValues("X-Content-Type-Options").First());
        Assert.Equal("DENY", resp.Headers.GetValues("X-Frame-Options").First());
        Assert.Equal(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
            resp.Headers.GetValues("Content-Security-Policy").First());

        var html = await resp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("&amp;amp;", html, StringComparison.OrdinalIgnoreCase);

        var metaMatch = Regex.Match(html, "<meta http-equiv=\"Refresh\" content=\"0; URL=([^\"]+)\" />", RegexOptions.CultureInvariant);
        Assert.True(metaMatch.Success, "Missing meta Refresh redirect tag.");

        var anchorMatch = Regex.Match(html, "<a[^>]*href=\"([^\"]+)\"[^>]*>Continue</a>", RegexOptions.CultureInvariant);
        Assert.True(anchorMatch.Success, "Missing fallback Continue anchor link.");

        var metaUrl = WebUtility.HtmlDecode(metaMatch.Groups[1].Value);
        var anchorUrl = WebUtility.HtmlDecode(anchorMatch.Groups[1].Value);
        Assert.Equal(metaUrl, anchorUrl);
        return new Uri(metaUrl);
    }

    private async Task<(string Body, HttpStatusCode Status)> SendRawMcpInitializeAsync(string path, string bearerToken)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, path)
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
                    clientInfo = new { name = "test-client", version = "1.0.0" }
                }
            })
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));

        var resp = await _publicClient.SendAsync(req);
        return (await resp.Content.ReadAsStringAsync(), resp.StatusCode);
    }

    private async Task<(string SessionId, HttpStatusCode Status)> InitializeMcpSessionAsync(string path, string bearerToken)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, path)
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
                    clientInfo = new { name = "test-client", version = "1.0.0" }
                }
            })
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));

        var resp = await _publicClient.SendAsync(req);
        var sessionId = resp.Headers.TryGetValues(ServerConstants.McpSessionIdHeaderName, out var vals)
            ? vals.FirstOrDefault() ?? string.Empty
            : string.Empty;
        return (sessionId, resp.StatusCode);
    }

    private async Task<(HttpStatusCode Status, JsonElement Payload)> CallMcpToolAsync(
        string path,
        string bearerToken,
        string sessionId,
        string toolName,
        object arguments)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = JsonContent.Create(new
            {
                jsonrpc = "2.0",
                id = 2,
                method = "tools/call",
                @params = new
                {
                    name = toolName,
                    arguments
                }
            })
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        if (!string.IsNullOrEmpty(sessionId))
        {
            req.Headers.Add(ServerConstants.McpSessionIdHeaderName, sessionId);
        }

        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));

        var resp = await _publicClient.SendAsync(req);
        var raw = await resp.Content.ReadAsStringAsync();
        if (resp.StatusCode != HttpStatusCode.OK || string.IsNullOrWhiteSpace(raw))
        {
            return (resp.StatusCode, default);
        }

        var mediaType = resp.Content.Headers.ContentType?.MediaType;
        if (string.Equals(mediaType, "text/event-stream", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var line in raw.Split('\n'))
            {
                var trimmed = line.Trim();
                if (trimmed.StartsWith("data:", StringComparison.Ordinal))
                {
                    var data = trimmed["data:".Length..].Trim();
                    if (!string.IsNullOrEmpty(data))
                    {
                        using var doc = JsonDocument.Parse(data);
                        return (resp.StatusCode, doc.RootElement.Clone());
                    }
                }
            }
        }

        using var jsonDoc = JsonDocument.Parse(raw);
        return (resp.StatusCode, jsonDoc.RootElement.Clone());
    }

    private static Task<HttpResponseMessage> PostFormAsync(HttpClient client, string path, Dictionary<string, string> fields) =>
        client.PostAsync(path, new FormUrlEncodedContent(fields));

    private static async Task<string> ReadUntilContainsAsync(StreamReader reader, string marker, CancellationToken ct)
    {
        var sb = new StringBuilder();
        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct);
            if (line is null)
            {
                break;
            }

            sb.AppendLine(line);
            if (sb.ToString().Contains(marker, StringComparison.Ordinal))
            {
                return sb.ToString();
            }
        }

        return sb.ToString();
    }

    private sealed class FakeMcpUpstreamHost : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private bool _disposed;

        public string McpUrl { get; }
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

                    if (holder is not null && HttpMethods.IsPost(ctx.Request.Method) && holder.FailNextPostWith401)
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
