using System.Data;
using System.Data.Common;
using System.IO.Pipelines;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Proxy;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Endpoints;
using Muara.Server.Features.Audit;
using Muara.Server.Features.Auth;
using Muara.Server.Features.Settings;
using Muara.Server.Security;
using Muara.Server.Services;
using Xunit;

namespace Muara.Tests;

[Collection("EnvVarMutation")]
public sealed class V030SettingsGrantsAuditTests : IDisposable
{
    private const string OwnerPassphrase = "muara-v030-test-passphrase";
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-v030-tests-" + Guid.NewGuid().ToString("N")[..10]);

    public V030SettingsGrantsAuditTests()
    {
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup on Windows SQLite handles.
        }
    }

    [Fact]
    public async Task MigrationV2ToV3_AndV4FutureGuard_PreserveDataAndFailFast()
    {
        var dbPath = Path.Combine(_tempDir, MuaraConstants.DefaultDatabaseFileName);
        var connStr = new SqliteConnectionStringBuilder { DataSource = dbPath }.ConnectionString;

        await using (var rawConn = new SqliteConnection(connStr))
        {
            await rawConn.OpenAsync();
            foreach (var res in new[] { "Muara.Core.Sql.001_init.sql", "Muara.Core.Sql.002_v020_dcr_and_stdio.sql" })
            {
                await using var cmd = rawConn.CreateCommand();
                cmd.CommandText = LoadEmbeddedSql(res);
                await cmd.ExecuteNonQueryAsync();
            }

            Assert.Equal(2, await ReadUserVersionAsync(rawConn));

            await using var seed = rawConn.CreateCommand();
            seed.CommandText = """
                INSERT INTO oauth_clients (client_id, client_name, client_secret_hash, redirect_uris_json, allowed_profile_slug, is_dynamic, token_endpoint_auth_method, created_utc)
                VALUES ('mur_client_v2', 'Legacy v2 Client', NULL, '["http://127.0.0.1:4000/cb"]', NULL, 0, 'none', '2026-06-01T00:00:00Z');

                INSERT INTO audit_logs (id, timestamp_utc, request_id, actor_type, profile_slug, upstream_slug, transport_type, tool_name, decision, error_code, duration_ms, summary)
                VALUES ('aud_v2', '2026-06-01T00:00:00Z', 'req_v2', 'pat', 'default', 'alpha', 'streamable_http', 'echo', 'allow', NULL, 5, 'Legacy v2 call');
                """;
            await seed.ExecuteNonQueryAsync();
        }

        await using var sp = BuildCoreSp();
        var initializer = sp.GetRequiredService<IDbFirstSchemaInitializer>();
        await initializer.InitializeAsync();
        await initializer.InitializeAsync(); // v3 no-op

        var dbFactory = sp.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            var client = await db.OAuthClients.AsNoTracking().SingleAsync(c => c.ClientId == "mur_client_v2");
            Assert.Equal("[\"authorization_code\",\"refresh_token\"]", client.GrantTypesJson);

            var audit = await db.AuditLogs.AsNoTracking().SingleAsync(a => a.Id == "aud_v2");
            Assert.Null(audit.ClientId);
            Assert.Null(audit.ActorName);

            var conn = db.Database.GetDbConnection();
            if (conn.State != ConnectionState.Open)
            {
                await conn.OpenAsync();
            }

            Assert.Equal(3, await ReadUserVersionAsync(conn));
        }

        // Future v4 DB must throw fail-fast.
        var futureDir = Path.Combine(_tempDir, "future-v4");
        Directory.CreateDirectory(futureDir);
        var futureDb = Path.Combine(futureDir, MuaraConstants.DefaultDatabaseFileName);
        await using (var rawConn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = futureDb }.ConnectionString))
        {
            await rawConn.OpenAsync();
            await using var cmd = rawConn.CreateCommand();
            cmd.CommandText = "PRAGMA user_version = 4;";
            await cmd.ExecuteNonQueryAsync();
        }

        await using var futureSp = BuildCoreSp(futureDir);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => futureSp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync());
        Assert.Contains("4", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void LiveApplyPrimitives_CircuitBreaker_DcrRateLimiter_AndStdioWorkingDirFailClosed()
    {
        // Q2: Empty or null AllowedStdioWorkingDirs rejects non-empty workingDir; empty workingDir stays allowed.
        var emptyWorkingDirs = new SecurityOptions
        {
            AllowStdioUpstreams = true,
            AllowedStdioCommands = ["node"],
            AllowedStdioWorkingDirs = []
        };
        var rejected = StdioUpstreamPolicy.Validate(emptyWorkingDirs, "node", null, _tempDir, null, null, false);
        Assert.True(rejected.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.InvalidWorkingDirectory, rejected.Error!.ErrorCode);
        Assert.Contains("AllowedStdioWorkingDirs", rejected.Error.Message, StringComparison.Ordinal);

        var nullWorkingDirs = new SecurityOptions
        {
            AllowStdioUpstreams = true,
            AllowedStdioCommands = ["node"],
            AllowedStdioWorkingDirs = null!
        };
        var rejectedNull = StdioUpstreamPolicy.Validate(nullWorkingDirs, "node", null, _tempDir, null, null, false);
        Assert.True(rejectedNull.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.InvalidWorkingDirectory, rejectedNull.Error!.ErrorCode);

        Assert.True(StdioUpstreamPolicy.Validate(emptyWorkingDirs, "node", null, null, null, null, false).IsSuccess);

        // Circuit breaker reads threshold and cooldown dynamically.
        var clock = new DateTimeOffset(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var baseOptions = new MuaraOptions
        {
            Proxy = new ProxyOptions { CircuitBreakerFailureThreshold = 2, CircuitBreakerCooldownSeconds = 10 }
        };
        var fakeSettings = new FakeGatewaySettingsProvider(GatewaySettingsSnapshot.FromOptions(baseOptions));
        var cb = new UpstreamCircuitBreaker(Options.Create(baseOptions), () => clock, fakeSettings);

        cb.RecordFailure("u1", MuaraConstants.ErrorCodes.UpstreamOffline);
        Assert.Equal(MuaraConstants.HealthStates.Degraded, cb.GetSnapshot("u1").HealthState);

        // Raise threshold 2 -> 4 before 2nd failure: must remain degraded.
        fakeSettings.ApplySnapshot(fakeSettings.Current.WithOverride(
            SettingKeyRegistry.ProxyCircuitBreakerFailureThreshold,
            4,
            SettingSource.Db));
        fakeSettings.ApplySnapshot(fakeSettings.Current.WithOverride(
            SettingKeyRegistry.ProxyCircuitBreakerCooldownSeconds,
            60,
            SettingSource.Db));

        cb.RecordFailure("u1", MuaraConstants.ErrorCodes.UpstreamOffline);
        Assert.Equal(MuaraConstants.HealthStates.Degraded, cb.GetSnapshot("u1").HealthState);
        cb.RecordFailure("u1", MuaraConstants.ErrorCodes.UpstreamOffline);
        Assert.Equal(MuaraConstants.HealthStates.Degraded, cb.GetSnapshot("u1").HealthState);
        cb.RecordFailure("u1", MuaraConstants.ErrorCodes.UpstreamOffline);
        Assert.Equal(MuaraConstants.HealthStates.Offline, cb.GetSnapshot("u1").HealthState);
        Assert.Equal(clock.AddSeconds(60), cb.GetSnapshot("u1").NextRetryUtc);

        // DcrRateLimiter enforces live limit without wiping existing IPv6 /64 sliding-window bucket.
        var time = new ManualTimeProvider(clock);
        var limit = 5;
        var limiter = new DcrRateLimiter(() => limit, TimeSpan.FromMinutes(1), timeProvider: time);
        const string ipv6Key = "2001:db8:abcd:1::/64";
        Assert.True(limiter.TryReserveAttempt(ipv6Key, out _));
        Assert.True(limiter.TryReserveAttempt(ipv6Key, out _));
        Assert.Equal(1, limiter.BucketCount);

        // Shrink limit 5 -> 2: existing count=2 in window must immediately block 3rd attempt.
        limit = 2;
        Assert.False(limiter.TryReserveAttempt(ipv6Key, out var retryAfter));
        Assert.True(retryAfter > 0);

        // Raise limit 2 -> 3: existing window bucket is preserved and permits exactly 1 more attempt.
        limit = 3;
        Assert.True(limiter.TryReserveAttempt(ipv6Key, out _));
        Assert.False(limiter.TryReserveAttempt(ipv6Key, out _));
    }

    [Fact]
    public async Task HealthProbeService_WakesImmediatelyWhenIntervalShrinks()
    {
        await using var sp = BuildCoreSp();
        await sp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();

        var refreshCount = 0;
        var secondRefresh = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var aggregator = new CountingCatalogAggregator(() =>
        {
            if (Interlocked.Increment(ref refreshCount) >= 2)
            {
                secondRefresh.TrySetResult();
            }
        });

        var options = new MuaraOptions
        {
            Proxy = new ProxyOptions { HealthProbeIntervalSeconds = 60 }
        };
        var fakeSettings = new FakeGatewaySettingsProvider(GatewaySettingsSnapshot.FromOptions(options));
        var broadcaster = new AdminEventBroadcaster();
        var sessionRegistry = new McpSessionRegistry(
            sp.GetRequiredService<IDbContextFactory<MuaraDbContext>>(),
            aggregator,
            NullLogger<McpSessionRegistry>.Instance);

        var probe = new UpstreamHealthProbeService(
            aggregator,
            sp.GetRequiredService<IDbContextFactory<MuaraDbContext>>(),
            broadcaster,
            sessionRegistry,
            Options.Create(options),
            NullLogger<UpstreamHealthProbeService>.Instance,
            fakeSettings);

        await probe.StartAsync(CancellationToken.None);
        try
        {
            // Give the initial warm cycle time to enter WaitForNextTickAsync.
            await Task.Delay(250);
            Assert.Equal(1, Volatile.Read(ref refreshCount));

            // Shrink 60s -> 5s: linked CTS wakes immediately without waiting 60s.
            fakeSettings.ApplySnapshot(fakeSettings.Current.WithOverride(
                SettingKeyRegistry.ProxyHealthProbeIntervalSeconds,
                5,
                SettingSource.Db));

            await secondRefresh.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.True(Volatile.Read(ref refreshCount) >= 2);
        }
        finally
        {
            await probe.StopAsync(CancellationToken.None);
            probe.Dispose();
            sessionRegistry.Dispose();
            broadcaster.Dispose();
        }
    }

    [Fact]
    public async Task SettingsApi_EnforcesPrecedence_Guards_SensitiveConfirm_Audit_Sse_AndRestartRequired()
    {
        var dbDir = Path.Combine(_tempDir, "settings-api");
        Directory.CreateDirectory(dbDir);
        var fakeMasterKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        string? savedSseEvent = null;
        var settingsEventReceived = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using (var harness = await V030Harness.StartAsync(
                         dbDir,
                         configValues: new Dictionary<string, string?>
                         {
                             ["Muara:Proxy:HealthProbeIntervalSeconds"] = "45"
                         },
                         configureOverride: opts =>
                         {
                             opts.Security.MasterKey = fakeMasterKey;
                         }))
        {
            // :8200 hard 404 on /admin/api/settings.
            var pubResp = await harness.PublicClient.GetAsync("/admin/api/settings");
            Assert.Equal(HttpStatusCode.NotFound, pubResp.StatusCode);

            // Unauth 401.
            var unauthResp = await harness.AdminClient.GetAsync("/admin/api/settings");
            Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);

            // Bad CSRF 403.
            using var badCsrfReq = new HttpRequestMessage(HttpMethod.Put, "/admin/api/settings")
            {
                Content = JsonContent.Create(new { updates = new { } })
            };
            badCsrfReq.Headers.Add("Cookie", harness.SessionCookie);
            badCsrfReq.Headers.Add(ServerConstants.CsrfHeaderName, "wrong-csrf");
            Assert.Equal(HttpStatusCode.Forbidden, (await harness.AdminClient.SendAsync(badCsrfReq)).StatusCode);

            // Subscribe SSE to verify zero-payload "settings_changed".
            var broadcaster = harness.App.Services.GetRequiredService<AdminEventBroadcaster>();
            Assert.True(broadcaster.TrySubscribe("test-session", out var sub));
            await using var subScope = sub!;
            var sseTask = Task.Run(async () =>
            {
                await foreach (var evt in subScope.Reader.ReadAllAsync())
                {
                    if (evt.EventType == "settings_changed")
                    {
                        savedSseEvent = evt.Data is null ? "null" : "non-null";
                        settingsEventReceived.TrySetResult(savedSseEvent);
                        break;
                    }
                }
            });

            // GET returns 14 writable keys, accurate env vs default source, safe readOnlySecurity (zero secrets).
            var getResp = await harness.SendAdminAsync(HttpMethod.Get, "/admin/api/settings");
            var getRaw = await getResp.Content.ReadAsStringAsync();
            Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
            Assert.DoesNotContain(fakeMasterKey, getRaw, StringComparison.Ordinal);
            Assert.DoesNotContain("pbkdf2", getRaw, StringComparison.OrdinalIgnoreCase);

            var initial = JsonSerializer.Deserialize<SettingsResponseDto>(getRaw, WebJson)!;
            Assert.Equal(14, initial.Settings.Count);
            Assert.False(initial.HasPendingRestart);
            var probeItem = initial.Settings.Single(s => s.Key == SettingKeyRegistry.ProxyHealthProbeIntervalSeconds);
            Assert.Equal("env", probeItem.Source);
            Assert.Equal(45, ((JsonElement)probeItem.Value).GetInt32());
            var breakerItem = initial.Settings.Single(s => s.Key == SettingKeyRegistry.ProxyCircuitBreakerFailureThreshold);
            Assert.Equal("default", breakerItem.Source);
            Assert.Equal("configured (env)", initial.ReadOnlySecurity.Single(r => r.Key == "Security.MasterKey").Value);
            Assert.Equal("env", initial.ReadOnlySecurity.Single(r => r.Key == "Security.MasterKey").Source);
            Assert.Equal("configured", initial.ReadOnlySecurity.Single(r => r.Key == "Security.OwnerPassphraseHash").Value);

            // Read-only & unknown keys -> 400.
            foreach (var badKey in new[] { "Host.PublicPort", "Security.AllowStdioUpstreams", "Security.MasterKey" })
            {
                var roResp = await harness.SendAdminAsync(HttpMethod.Put, "/admin/api/settings", new
                {
                    updates = new Dictionary<string, object> { [badKey] = 123 }
                });
                Assert.Equal(HttpStatusCode.BadRequest, roResp.StatusCode);
                Assert.Contains(MuaraConstants.ErrorCodes.SettingReadOnly, await roResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);
            }

            var unkResp = await harness.SendAdminAsync(HttpMethod.Put, "/admin/api/settings", new
            {
                updates = new Dictionary<string, object> { ["Proxy.NonExistent"] = 123 }
            });
            Assert.Equal(HttpStatusCode.BadRequest, unkResp.StatusCode);
            Assert.Contains(MuaraConstants.ErrorCodes.UnknownSettingKey, await unkResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // Duplicate setting key after trim -> 400 VALIDATION_FAILED (no EF duplicate-PK 500).
            var dupResp = await harness.SendAdminAsync(HttpMethod.Put, "/admin/api/settings", new
            {
                updates = new Dictionary<string, object>
                {
                    [SettingKeyRegistry.ProxyHealthProbeIntervalSeconds] = 10,
                    [$" {SettingKeyRegistry.ProxyHealthProbeIntervalSeconds} "] = 20
                }
            });
            Assert.Equal(HttpStatusCode.BadRequest, dupResp.StatusCode);
            Assert.Contains(MuaraConstants.ErrorCodes.ValidationFailed, await dupResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // Sensitive key without confirmSensitive -> 400 SENSITIVE_CONFIRMATION_REQUIRED.
            var unconfirmed = await harness.SendAdminAsync(HttpMethod.Put, "/admin/api/settings", new
            {
                updates = new Dictionary<string, object> { [SettingKeyRegistry.AuthEnableDynamicClientRegistration] = true },
                confirmSensitive = false
            });
            Assert.Equal(HttpStatusCode.BadRequest, unconfirmed.StatusCode);
            Assert.Contains(MuaraConstants.ErrorCodes.SensitiveConfirmationRequired, await unconfirmed.Content.ReadAsStringAsync(), StringComparison.Ordinal);

            // Invalid redirect URI patterns -> 400 VALIDATION_FAILED.
            foreach (var badPatterns in new[]
                     {
                         Array.Empty<string>(),
                         new[] { "*" },
                         new[] { "*://example.com/cb" },
                         new[] { "ftp://example.com/cb" },
                         new[] { "http://*/cb" },
                         new[] { "https://example.com/cb\n" }
                     })
            {
                var badPatResp = await harness.SendAdminAsync(HttpMethod.Put, "/admin/api/settings", new
                {
                    updates = new Dictionary<string, object> { [SettingKeyRegistry.AuthAllowedRedirectUriPatterns] = badPatterns },
                    confirmSensitive = true
                });
                Assert.Equal(HttpStatusCode.BadRequest, badPatResp.StatusCode);
                Assert.Contains(MuaraConstants.ErrorCodes.ValidationFailed, await badPatResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);
            }

            // Happy path PUT live + sensitive + restart-required.
            var putResp = await harness.SendAdminAsync(HttpMethod.Put, "/admin/api/settings", new
            {
                updates = new Dictionary<string, object>
                {
                    [SettingKeyRegistry.ProxyHealthProbeIntervalSeconds] = 10,
                    [SettingKeyRegistry.ProxyCircuitBreakerFailureThreshold] = 5,
                    [SettingKeyRegistry.AuthEnableDynamicClientRegistration] = true,
                    [SettingKeyRegistry.AuthAllowedRedirectUriPatterns] = new[] { "https://app.example.com/cb", "http://127.0.0.1:*/*" },
                    [SettingKeyRegistry.ProxySessionIdleMinutes] = 60,
                    [SettingKeyRegistry.ProxyMaxIdleSessionCount] = 500
                },
                confirmSensitive = true
            });
            Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);
            var updated = await putResp.Content.ReadFromJsonAsync<SettingsResponseDto>(WebJson);
            Assert.NotNull(updated);
            Assert.True(updated.HasPendingRestart);
            Assert.Equal("db", updated.Settings.Single(s => s.Key == SettingKeyRegistry.ProxyHealthProbeIntervalSeconds).Source);
            Assert.True(updated.Settings.Single(s => s.Key == SettingKeyRegistry.ProxySessionIdleMinutes).PendingRestart);
            Assert.True(updated.Settings.Single(s => s.Key == SettingKeyRegistry.ProxyMaxIdleSessionCount).PendingRestart);

            // Live discovery & capabilities immediately reflect DCR=true.
            var disco = await harness.PublicClient.GetFromJsonAsync<JsonElement>("/.well-known/oauth-authorization-server");
            Assert.True(disco.TryGetProperty("registration_endpoint", out _));
            var caps = await (await harness.SendAdminAsync(HttpMethod.Get, "/admin/api/capabilities")).Content.ReadFromJsonAsync<JsonElement>();
            Assert.True(caps.GetProperty("enableDynamicClientRegistration").GetBoolean());

            // Boot-only HttpServerTransportOptions remains 30m / 200 before restart.
            var transportOpts = harness.App.Services.GetRequiredService<IOptions<HttpServerTransportOptions>>().Value;
            Assert.Equal(TimeSpan.FromMinutes(30), transportOpts.IdleTimeout);
            Assert.Equal(200, transportOpts.MaxIdleSessionCount);

            // SSE event was zero-payload.
            Assert.Equal("null", await settingsEventReceived.Task.WaitAsync(TimeSpan.FromSeconds(3)));

            // DELETE ?key=... reverts env-backed setting to source="env" & value=45.
            var resetResp = await harness.SendAdminAsync(
                HttpMethod.Delete,
                $"/admin/api/settings?key={Uri.EscapeDataString(SettingKeyRegistry.ProxyHealthProbeIntervalSeconds)}");
            Assert.Equal(HttpStatusCode.OK, resetResp.StatusCode);
            var afterReset = await resetResp.Content.ReadFromJsonAsync<SettingsResponseDto>(WebJson);
            var resetProbe = afterReset!.Settings.Single(s => s.Key == SettingKeyRegistry.ProxyHealthProbeIntervalSeconds);
            Assert.Equal("env", resetProbe.Source);
            Assert.Equal(45, ((JsonElement)resetProbe.Value).GetInt32());

            // Audit logs recorded settings.update and settings.reset.
            var auditResp = await harness.SendAdminAsync(HttpMethod.Get, "/admin/api/audit?limit=20");
            var audits = await auditResp.Content.ReadFromJsonAsync<List<AuditLogDto>>(WebJson);
            Assert.Contains(audits!, a => a.ToolName == "settings.update" && a.ActorType == ServerConstants.ActorTypes.Admin);
            Assert.Contains(audits!, a => a.ToolName == "settings.reset" && a.ActorType == ServerConstants.ActorTypes.Admin);

            // Seed one corrupt DB row to verify startup falls back safely.
            var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
            await using (var db = await dbFactory.CreateDbContextAsync())
            {
                db.Settings.Add(new SettingEntity
                {
                    Key = SettingKeyRegistry.ProxyCircuitBreakerCooldownSeconds,
                    ValueJson = "{not-valid-json",
                    UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
                });
                await db.SaveChangesAsync();
            }

            await broadcaster.DisposeAsyncCompat();
            await sseTask;
        }

        // Restart second host against the same SQLite DB: restart-required values apply on boot, corrupt row falls back!
        await using (var restarted = await V030Harness.StartAsync(dbDir))
        {
            var transportOpts = restarted.App.Services.GetRequiredService<IOptions<HttpServerTransportOptions>>().Value;
            Assert.Equal(TimeSpan.FromMinutes(60), transportOpts.IdleTimeout);
            Assert.Equal(500, transportOpts.MaxIdleSessionCount);

            var resp = await (await restarted.SendAdminAsync(HttpMethod.Get, "/admin/api/settings")).Content.ReadFromJsonAsync<SettingsResponseDto>(WebJson);
            Assert.False(resp!.HasPendingRestart);
            var cooldown = resp.Settings.Single(s => s.Key == SettingKeyRegistry.ProxyCircuitBreakerCooldownSeconds);
            Assert.Equal("default", cooldown.Source);
            Assert.Equal(15, ((JsonElement)cooldown.Value).GetInt32());
        }

        // ValidateStartupOptions bounds check.
        var badStartup = new MuaraOptions
        {
            Security = new SecurityOptions { OwnerPassphraseHash = PassphraseHasher.Hash(OwnerPassphrase) },
            Proxy = new ProxyOptions { SessionIdleMinutes = 2, MaxIdleSessionCount = 5 }
        };
        var startupErrors = MuaraHostBuilder.ValidateStartupOptions(badStartup);
        Assert.Contains(startupErrors, e => e.Contains("SessionIdleMinutes", StringComparison.Ordinal));
        Assert.Contains(startupErrors, e => e.Contains("MaxIdleSessionCount", StringComparison.Ordinal));
    }

    [Fact]
    public async Task OAuthGrantTypes_DcrAuthCodeOnly_BlocksRefreshToken_AndOmittedDefaultsRemainCompatible()
    {
        var dbDir = Path.Combine(_tempDir, "oauth-grants");
        Directory.CreateDirectory(dbDir);

        await using var harness = await V030Harness.StartAsync(dbDir, configureOverride: opts =>
        {
            opts.Auth.EnableDynamicClientRegistration = true;
            opts.Auth.MaxDynamicOAuthClients = 10;
        });

        // 1. DCR with explicit ["authorization_code"].
        const string redirectUri = "http://127.0.0.1:49152/callback";
        var dcrAuthOnlyResp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "AuthCode Only App",
            redirect_uris = new[] { redirectUri },
            token_endpoint_auth_method = "none",
            grant_types = new[] { "authorization_code" }
        });
        Assert.Equal(HttpStatusCode.Created, dcrAuthOnlyResp.StatusCode);
        var dcrAuthOnly = await dcrAuthOnlyResp.Content.ReadFromJsonAsync<JsonElement>();
        var authOnlyClientId = dcrAuthOnly.GetProperty("client_id").GetString()!;

        // Complete authorize + code exchange -> no refresh_token returned or stored.
        var (code1, verifier1) = await ApproveOAuthCodeAsync(harness, authOnlyClientId, redirectUri);
        var tokenResp1 = await harness.PublicClient.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = authOnlyClientId,
            ["code"] = code1,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier1
        }));
        Assert.Equal(HttpStatusCode.OK, tokenResp1.StatusCode);
        var tokenJson1 = await tokenResp1.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(tokenJson1.TryGetProperty("access_token", out _));
        Assert.False(tokenJson1.TryGetProperty("refresh_token", out _));

        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            var stored = await db.OAuthClients.AsNoTracking().SingleAsync(c => c.ClientId == authOnlyClientId);
            Assert.Equal("[\"authorization_code\"]", stored.GrantTypesJson);
            Assert.Equal(0, await db.OAuthTokens.AsNoTracking().CountAsync(t => t.ClientId == authOnlyClientId && t.TokenType == ServerConstants.TokenTypes.Refresh));
        }

        // Attempting grant_type=refresh_token returns 400 unauthorized_client + audit deny.
        var deniedRefreshResp = await harness.PublicClient.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = authOnlyClientId,
            ["refresh_token"] = "mur_rt_fake_attempt"
        }));
        Assert.Equal(HttpStatusCode.BadRequest, deniedRefreshResp.StatusCode);
        var deniedRefreshBody = await deniedRefreshResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("unauthorized_client", deniedRefreshBody.GetProperty("error").GetString());

        var auditList = await (await harness.SendAdminAsync(HttpMethod.Get, "/admin/api/audit?limit=10")).Content.ReadFromJsonAsync<List<AuditLogDto>>(WebJson);
        Assert.Contains(auditList!, a =>
            a.ErrorCode == "unauthorized_client" &&
            a.Decision == ServerConstants.Decisions.Deny &&
            a.ClientId == authOnlyClientId &&
            a.ActorName == "AuthCode Only App");

        // 2. Q6: DCR omitting grant_types defaults to ["authorization_code","refresh_token"].
        var dcrDefaultResp = await harness.PublicClient.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Default Grants App",
            redirect_uris = new[] { redirectUri },
            token_endpoint_auth_method = "none"
        });
        Assert.Equal(HttpStatusCode.Created, dcrDefaultResp.StatusCode);
        var defaultClientId = (await dcrDefaultResp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("client_id").GetString()!;

        var (code2, verifier2) = await ApproveOAuthCodeAsync(harness, defaultClientId, redirectUri);
        var tokenResp2 = await harness.PublicClient.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = defaultClientId,
            ["code"] = code2,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier2
        }));
        Assert.Equal(HttpStatusCode.OK, tokenResp2.StatusCode);
        Assert.True((await tokenResp2.Content.ReadFromJsonAsync<JsonElement>()).TryGetProperty("refresh_token", out _));

        // 3. Admin CRUD: create with ["authorization_code"], update omitting grantTypes preserves existing, reject invalid.
        var badCreate = await harness.SendAdminAsync(HttpMethod.Post, "/admin/api/oauth-clients", new
        {
            clientName = "Invalid Grants",
            redirectUris = new[] { redirectUri },
            grantTypes = new[] { "refresh_token" }
        });
        Assert.Equal(HttpStatusCode.BadRequest, badCreate.StatusCode);

        var createAdminResp = await harness.SendAdminAsync(HttpMethod.Post, "/admin/api/oauth-clients", new
        {
            clientName = "Static AuthOnly",
            redirectUris = new[] { redirectUri },
            grantTypes = new[] { "authorization_code" }
        });
        Assert.Equal(HttpStatusCode.Created, createAdminResp.StatusCode);
        var createdStatic = await createAdminResp.Content.ReadFromJsonAsync<CreateOAuthClientResult>(WebJson);
        Assert.Equal(["authorization_code"], createdStatic!.Client.GrantTypes);

        var updatePreserveResp = await harness.SendAdminAsync(HttpMethod.Put, $"/admin/api/oauth-clients/{createdStatic.Client.ClientId}", new
        {
            clientName = "Static AuthOnly Renamed",
            redirectUris = new[] { redirectUri }
        });
        Assert.Equal(HttpStatusCode.OK, updatePreserveResp.StatusCode);
        var updatedStatic = await updatePreserveResp.Content.ReadFromJsonAsync<OAuthClientDto>(WebJson);
        Assert.Equal(["authorization_code"], updatedStatic!.GrantTypes);
    }

    [Fact]
    public async Task AuditActorAttribution_SurvivesClientDelete_SupportsSearch_AndOverviewCountsAreExact()
    {
        var dbDir = Path.Combine(_tempDir, "audit-overview");
        Directory.CreateDirectory(dbDir);

        var toolSchema = JsonDocument.Parse("""{"type":"object"}""").RootElement.Clone();
        await using var upstream = await FakeMcpUpstreamHost.StartAsync(
            "echo-v030",
            [new Tool { Name = "ping_v030", InputSchema = toolSchema }],
            (_, _, _) => Task.FromResult(new CallToolResult
            {
                Content = [new TextContentBlock { Text = "pong" }]
            }));

        await using var harness = await V030Harness.StartAsync(dbDir, configureOverride: opts =>
        {
            opts.Security.AllowPrivateNetworkUpstreams = true;
            opts.Auth.EnableDynamicClientRegistration = true;
        });

        // Register upstream attached to default profile.
        var upResp = await harness.SendAdminAsync(HttpMethod.Post, "/admin/api/upstreams", new
        {
            slug = "echo-v030",
            displayName = "Echo V030",
            url = upstream.McpUrl,
            enabled = true,
            attachToDefaultProfileOnCreate = true
        });
        Assert.Equal(HttpStatusCode.OK, upResp.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await harness.SendAdminAsync(HttpMethod.Post, "/admin/api/upstreams/echo-v030/refresh")).StatusCode);

        // Create named PAT & call tool.
        var patCreate = await harness.SendAdminAsync(HttpMethod.Post, "/admin/api/pats", new
        {
            name = "Deploy Bot mur_live_secretleak"
        });
        var patResult = await patCreate.Content.ReadFromJsonAsync<CreatePatResult>(WebJson);
        await InvokeMcpToolAsync($"{harness.PublicBaseUrl}/mcp", patResult!.PlaintextToken, "ping_v030");

        // Create named OAuth client, mint access token, call tool, then revoke + delete client.
        const string cb = "http://127.0.0.1:49155/cb";
        var oauthCreate = await (await harness.SendAdminAsync(HttpMethod.Post, "/admin/api/oauth-clients", new
        {
            clientName = "Temporary IDE Client",
            redirectUris = new[] { cb }
        })).Content.ReadFromJsonAsync<CreateOAuthClientResult>(WebJson);
        var oauthClientId = oauthCreate!.Client.ClientId;

        var (code, verifier) = await ApproveOAuthCodeAsync(harness, oauthClientId, cb);
        var tokenJson = await (await harness.PublicClient.PostAsync("/oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = oauthClientId,
            ["code"] = code,
            ["redirect_uri"] = cb,
            ["code_verifier"] = verifier
        }))).Content.ReadFromJsonAsync<JsonElement>();
        var accessToken = tokenJson.GetProperty("access_token").GetString()!;

        await InvokeMcpToolAsync($"{harness.PublicBaseUrl}/mcp", accessToken, "ping_v030");

        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminAsync(HttpMethod.Post, $"/admin/api/oauth-clients/{oauthClientId}/revoke")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await harness.SendAdminAsync(HttpMethod.Delete, $"/admin/api/oauth-clients/{oauthClientId}")).StatusCode);

        // Also record a stdio call via McpToolAuditHelper to verify actorName="stdio".
        await McpToolAuditHelper.InvokeAndAuditAsync(
            harness.App.Services.GetRequiredService<IToolCatalogAggregator>(),
            harness.App.Services.GetRequiredService<IAuditLogWriter>(),
            payloadBuffer: null,
            requestId: "req-stdio-v030",
            actorType: ServerConstants.ActorTypes.StdioLocal,
            profileSlug: MuaraConstants.DefaultProfileSlug,
            toolName: "ping_v030",
            arguments: null,
            ct: CancellationToken.None,
            clientId: null,
            actorName: "stdio");

        var allAudits = await (await harness.SendAdminAsync(HttpMethod.Get, "/admin/api/audit?limit=50")).Content.ReadFromJsonAsync<List<AuditLogDto>>(WebJson);
        var patAudit = allAudits!.Single(a => a.ActorType == ServerConstants.ActorTypes.Pat && a.ToolName == "ping_v030");
        Assert.Equal(patResult.Pat.Id, patAudit.ClientId);
        Assert.DoesNotContain("mur_live_secretleak", patAudit.ActorName!, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", patAudit.ActorName!, StringComparison.Ordinal);

        var oauthAudit = allAudits!.Single(a => a.ActorType == ServerConstants.ActorTypes.OAuth && a.ToolName == "ping_v030");
        Assert.Equal(oauthClientId, oauthAudit.ClientId);
        Assert.Equal("Temporary IDE Client", oauthAudit.ActorName);

        var stdioAudit = allAudits!.Single(a => a.RequestId == "req-stdio-v030");
        Assert.Null(stdioAudit.ClientId);
        Assert.Equal("stdio", stdioAudit.ActorName);

        // Search filter matches ActorName & ClientId.
        var filtered = await (await harness.SendAdminAsync(HttpMethod.Get, "/admin/api/audit?search=Temporary")).Content.ReadFromJsonAsync<List<AuditLogDto>>(WebJson);
        Assert.Single(filtered!);
        Assert.Equal(oauthClientId, filtered![0].ClientId);

        // Wildcard chars are escaped cleanly (must not match everything).
        var escapedSearch = await (await harness.SendAdminAsync(HttpMethod.Get, "/admin/api/audit?search=%25")).Content.ReadFromJsonAsync<List<AuditLogDto>>(WebJson);
        Assert.Empty(escapedSearch!);

        // Q3: Overview counts handle null expiry, expiring-within-7d, expired, revoked, and non-Z offset (+07:00).
        var dbFactory = harness.App.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        var now = DateTimeOffset.UtcNow;
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            // Add: 1 expiring PAT (+07:00 offset within 7d), 1 expired PAT, 1 revoked PAT.
            var expiringPlus7 = now.AddDays(3).ToOffset(TimeSpan.FromHours(7)).ToString("O");
            db.Pats.AddRange(
                new PatEntity { Id = "pat_exp3d", Name = "Exp3d", TokenPrefix = "mur_live_e", TokenHash = "h_e3", ExpiresUtc = expiringPlus7, CreatedUtc = now.ToString("O") },
                new PatEntity { Id = "pat_old", Name = "Old", TokenPrefix = "mur_live_o", TokenHash = "h_old", ExpiresUtc = now.AddHours(-2).ToString("O"), CreatedUtc = now.ToString("O") },
                new PatEntity { Id = "pat_rev", Name = "Rev", TokenPrefix = "mur_live_r", TokenHash = "h_rev", RevokedUtc = now.ToString("O"), CreatedUtc = now.ToString("O") });

            // Add: 1 expiring dynamic OAuth client (unconfigured []), 1 expired dynamic client.
            db.OAuthClients.AddRange(
                new OAuthClientEntity { ClientId = "mur_client_dyn_exp", ClientName = "DynExp", RedirectUrisJson = "[]", IsDynamic = true, ExpiresUtc = now.AddDays(2).ToString("O"), CreatedUtc = now.ToString("O") },
                new OAuthClientEntity { ClientId = "mur_client_dyn_dead", ClientName = "DynDead", RedirectUrisJson = "[]", IsDynamic = true, ExpiresUtc = now.AddHours(-1).ToString("O"), CreatedUtc = now.ToString("O") });

            await db.SaveChangesAsync();
        }

        var overview = await (await harness.SendAdminAsync(HttpMethod.Get, "/admin/api/overview")).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(2, overview.GetProperty("activePatsCount").GetInt32()); // Deploy Bot (never) + Exp3d
        Assert.Equal(2, overview.GetProperty("activeOAuthClientsCount").GetInt32()); // Bootstrap default + DynExp
        Assert.Equal(2, overview.GetProperty("unconfiguredOAuthClientsCount").GetInt32()); // Bootstrap default + DynExp
        Assert.Equal(2, overview.GetProperty("expiringCredentialsCount").GetInt32()); // Exp3d + DynExp
    }

    [Fact]
    public async Task SseKeepalive_SerializesConcurrentWrites_AndLiveAuditLogsSafeExceptionType()
    {
        var httpContext = new DefaultHttpContext();
        var responseFeature = new StartedHttpResponseFeature();
        httpContext.Features.Set<IHttpResponseFeature>(responseFeature);
        httpContext.Response.StatusCode = StatusCodes.Status200OK;
        httpContext.Response.ContentType = "text/event-stream";

        var inner = new TrackingResponseBodyFeature(responseFeature);
        using var feature = new PublicMcpEndpoints.SseKeepaliveResponseBodyFeature(inner, httpContext);

        // Concurrent StartAsync + FlushAsync calls must serialize and emit keepalive at most once.
        var tasks = new List<Task>
        {
            feature.StartAsync(),
            feature.Writer.FlushAsync().AsTask(),
            feature.Writer.FlushAsync().AsTask(),
            feature.Stream.FlushAsync()
        };
        await Task.WhenAll(tasks);

        Assert.False(inner.SawConcurrentAccess);
        var text = Encoding.UTF8.GetString(inner.CapturedBytes);
        var occurrences = text.Split(": ok\n\n", StringSplitOptions.None).Length - 1;
        Assert.Equal(1, occurrences);

        // LiveAuditPayloadBuffer logs exception type only on serialization failure.
        var capturedLogs = new List<string>();
        var logger = new ListLogger<LiveAuditPayloadBuffer>(capturedLogs);
        var buffer = new LiveAuditPayloadBuffer(
            Options.Create(new MuaraOptions { Security = new SecurityOptions { AllowLivePayloadCapture = true } }),
            new OutputRedactor(),
            timeProvider: null,
            logger: logger);
        Assert.True(buffer.TrySetCapture(true, 5, out _));

        // Corrupt JsonElement via disposed JsonDocument triggers InvalidOperationException cleanly.
        JsonElement disposedElement;
        using (var doc = JsonDocument.Parse("""{"k":"secret-raw-msg"}"""))
        {
            disposedElement = doc.RootElement;
        }

        buffer.Record(
            "req-corrupt-arg",
            DateTimeOffset.UtcNow,
            "u",
            MuaraConstants.TransportTypes.StreamableHttp,
            "t",
            "allow",
            null,
            1,
            new Dictionary<string, JsonElement> { ["a"] = disposedElement },
            new CallToolResult());

        Assert.True(buffer.TryGet("req-corrupt-arg", out var entry));
        Assert.Equal("{}", entry!.ArgsJson);
        Assert.Contains(capturedLogs, l => l.Contains("InvalidOperationException", StringComparison.Ordinal) || l.Contains("ObjectDisposedException", StringComparison.Ordinal));
        Assert.DoesNotContain(capturedLogs, l => l.Contains("secret-raw-msg", StringComparison.Ordinal));
    }

    [Fact]
    public async Task QaHardeningGuards_FailClosedGrantTypes_PostDisposeKeepalive_AndBodyFeatureRestoration()
    {
        // (b) Corrupt/empty grant_types_json fails closed to ["authorization_code"] (omits refresh_token).
        foreach (var raw in new string?[] { null, "", "   ", "{corrupt-json", "[]", "[\"refresh_token\"]", "[\"unknown\"]" })
        {
            var grants = OAuthClientJsonHelper.DeserializeGrantTypes(raw);
            Assert.Equal(["authorization_code"], grants);
            Assert.False(OAuthClientJsonHelper.HasRefreshTokenGrant(raw));
        }

        Assert.Equal(
            ["authorization_code", "refresh_token"],
            OAuthClientJsonHelper.DeserializeGrantTypes("[\"authorization_code\",\"refresh_token\"]"));
        Assert.True(OAuthClientJsonHelper.HasRefreshTokenGrant("[\"authorization_code\",\"refresh_token\"]"));

        // (c1) SseKeepaliveResponseBodyFeature survives post-dispose writes/flushes cleanly without ObjectDisposedException.
        var postDisposeCtx = new DefaultHttpContext();
        var postDisposeRespFeature = new StartedHttpResponseFeature();
        postDisposeCtx.Features.Set<IHttpResponseFeature>(postDisposeRespFeature);
        postDisposeCtx.Response.StatusCode = StatusCodes.Status200OK;
        postDisposeCtx.Response.ContentType = "text/event-stream";

        var postDisposeInner = new TrackingResponseBodyFeature(postDisposeRespFeature);
        var postDisposeFeature = new PublicMcpEndpoints.SseKeepaliveResponseBodyFeature(postDisposeInner, postDisposeCtx);
        postDisposeFeature.Dispose();

        await postDisposeFeature.StartAsync();
        await postDisposeFeature.Stream.FlushAsync();
        await postDisposeFeature.Stream.WriteAsync(new byte[] { (byte)'a' }, 0, 1);
        await postDisposeFeature.Stream.WriteAsync("b"u8.ToArray().AsMemory());
        await postDisposeFeature.Writer.FlushAsync();
        await postDisposeFeature.Writer.WriteAsync("c"u8.ToArray().AsMemory());

        var postDisposeText = Encoding.UTF8.GetString(postDisposeInner.CapturedBytes);
        Assert.DoesNotContain(": ok\n\n", postDisposeText, StringComparison.Ordinal);
        Assert.Equal("abc", postDisposeText);

        // (c2) UsePublicMcpAuth restores original IHttpResponseBodyFeature before disposing wrapper (normal + exception exit).
        var dbDir = Path.Combine(_tempDir, "body-feature-restore");
        Directory.CreateDirectory(dbDir);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMuaraCore(new ConfigurationBuilder().Build(), opts => { opts.DataDirectory = dbDir; });
        services.AddSingleton<BoundPortsState>();
        services.AddSingleton<IToolCatalogAggregator>(new CountingCatalogAggregator(() => { }));
        services.AddSingleton<McpSessionRegistry>();
        await using var sp = services.BuildServiceProvider(validateScopes: true);
        await sp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();

        var plaintextPat = TokenCrypto.GeneratePat();
        var dbFactory = sp.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            db.Pats.Add(new PatEntity
            {
                Id = "pat_body_restore",
                Name = "Body Restore Test",
                TokenPrefix = plaintextPat[..12],
                TokenHash = TokenCrypto.ComputeSha256Hex(plaintextPat),
                CreatedUtc = DateTimeOffset.UtcNow.ToString("O")
            });
            await db.SaveChangesAsync();
        }

        var sawWrapperOnNormal = false;
        var normalApp = new ApplicationBuilder(sp);
        normalApp.UsePublicMcpAuth();
        normalApp.Run(ctx =>
        {
            sawWrapperOnNormal = ctx.Features.Get<IHttpResponseBodyFeature>() is PublicMcpEndpoints.SseKeepaliveResponseBodyFeature;
            return Task.CompletedTask;
        });

        var normalCtx = new DefaultHttpContext { RequestServices = sp };
        var normalRespFeature = new StartedHttpResponseFeature();
        var normalBody = new TrackingResponseBodyFeature(normalRespFeature);
        normalCtx.Features.Set<IHttpResponseFeature>(normalRespFeature);
        normalCtx.Features.Set<IHttpResponseBodyFeature>(normalBody);
        normalCtx.Request.Method = HttpMethods.Get;
        normalCtx.Request.Path = "/mcp";
        normalCtx.Request.Headers.Authorization = $"Bearer {plaintextPat}";

        await normalApp.Build()(normalCtx);
        Assert.True(sawWrapperOnNormal);
        Assert.Same(normalBody, normalCtx.Features.Get<IHttpResponseBodyFeature>());

        var sawWrapperOnThrow = false;
        var throwingApp = new ApplicationBuilder(sp);
        throwingApp.UsePublicMcpAuth();
        throwingApp.Run(ctx =>
        {
            sawWrapperOnThrow = ctx.Features.Get<IHttpResponseBodyFeature>() is PublicMcpEndpoints.SseKeepaliveResponseBodyFeature;
            throw new InvalidOperationException("boom");
        });

        var throwCtx = new DefaultHttpContext { RequestServices = sp };
        var throwRespFeature = new StartedHttpResponseFeature();
        var throwBody = new TrackingResponseBodyFeature(throwRespFeature);
        throwCtx.Features.Set<IHttpResponseFeature>(throwRespFeature);
        throwCtx.Features.Set<IHttpResponseBodyFeature>(throwBody);
        throwCtx.Request.Method = HttpMethods.Get;
        throwCtx.Request.Path = "/mcp";
        throwCtx.Request.Headers.Authorization = $"Bearer {plaintextPat}";

        await Assert.ThrowsAsync<InvalidOperationException>(() => throwingApp.Build()(throwCtx));
        Assert.True(sawWrapperOnThrow);
        Assert.Same(throwBody, throwCtx.Features.Get<IHttpResponseBodyFeature>());
    }

    private ServiceProvider BuildCoreSp(string? dataDir = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMuaraCore(new ConfigurationBuilder().Build(), opts =>
        {
            opts.DataDirectory = dataDir ?? _tempDir;
        });
        return services.BuildServiceProvider(validateScopes: true);
    }

    private static async Task<(string Code, string Verifier)> ApproveOAuthCodeAsync(
        V030Harness harness,
        string clientId,
        string redirectUri)
    {
        var verifier = "v030_verifier_" + Guid.NewGuid().ToString("N") + "_padding_for_pkce";
        var challenge = Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

        var getUrl = $"/oauth/authorize?response_type=code&client_id={Uri.EscapeDataString(clientId)}&redirect_uri={Uri.EscapeDataString(redirectUri)}&code_challenge={Uri.EscapeDataString(challenge)}&code_challenge_method=S256&state=s1";
        var getResp = await harness.PublicClient.GetAsync(getUrl);
        var html = await getResp.Content.ReadAsStringAsync();
        Assert.True(getResp.StatusCode == HttpStatusCode.OK, $"Authorize GET failed: {(int)getResp.StatusCode} {html}");

        var csrfCookie = getResp.Headers.GetValues("Set-Cookie").First().Split(';')[0];
        var csrfToken = ExtractHiddenInput(html, "csrf_token");

        using var postReq = new HttpRequestMessage(HttpMethod.Post, "/oauth/authorize")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["response_type"] = "code",
                ["client_id"] = clientId,
                ["redirect_uri"] = redirectUri,
                ["code_challenge"] = challenge,
                ["code_challenge_method"] = "S256",
                ["state"] = "s1",
                ["csrf_token"] = csrfToken,
                ["action"] = "approve",
                ["passphrase"] = OwnerPassphrase
            })
        };
        postReq.Headers.Add("Cookie", csrfCookie);

        var postResp = await harness.PublicClient.SendAsync(postReq);
        var postBody = await postResp.Content.ReadAsStringAsync();
        Assert.True(postResp.StatusCode == HttpStatusCode.OK, $"Authorize POST failed: {(int)postResp.StatusCode} {postBody}");

        var marker = "<a class=\"continue\" href=\"";
        var idx = postBody.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(idx >= 0, $"Missing trampoline URL in: {postBody}");
        var start = idx + marker.Length;
        var end = postBody.IndexOf('"', start);
        var redirectUrl = WebUtility.HtmlDecode(postBody[start..end]);
        var code = HttpUtility.ParseQueryString(new Uri(redirectUrl).Query)["code"]!;
        return (code, verifier);
    }

    private static async Task InvokeMcpToolAsync(string mcpUrl, string bearerToken, string toolName)
    {
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false });
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);

        await using var transport = new HttpClientTransport(new HttpClientTransportOptions
        {
            Endpoint = new Uri(mcpUrl),
            TransportMode = HttpTransportMode.StreamableHttp
        }, http);

        await using var client = await McpClient.CreateAsync(transport);
        var result = await client.CallToolAsync(toolName, new Dictionary<string, object?>());
        Assert.NotEqual(true, result.IsError);
    }

    private static string ExtractHiddenInput(string html, string name)
    {
        var marker = $"name=\"{name}\" value=\"";
        var idx = html.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(idx >= 0, $"Missing hidden input '{name}'.");
        var start = idx + marker.Length;
        var end = html.IndexOf('"', start);
        return WebUtility.HtmlDecode(html[start..end]);
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static async Task<int> ReadUserVersionAsync(DbConnection connection)
    {
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "PRAGMA user_version;";
        var raw = await cmd.ExecuteScalarAsync();
        return raw is null or DBNull ? 0 : Convert.ToInt32(raw, System.Globalization.CultureInfo.InvariantCulture);
    }

    private static string LoadEmbeddedSql(string resourceName)
    {
        using var stream = typeof(DbFirstSchemaInitializer).Assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidOperationException($"Missing embedded SQL '{resourceName}'.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private sealed class FakeGatewaySettingsProvider(GatewaySettingsSnapshot initial) : IGatewaySettingsProvider
    {
        private GatewaySettingsSnapshot _current = initial;
        public GatewaySettingsSnapshot Current => Volatile.Read(ref _current);
        public event Action<GatewaySettingsSnapshot>? Changed;

        public void ApplySnapshot(GatewaySettingsSnapshot snapshot)
        {
            Volatile.Write(ref _current, snapshot);
            Changed?.Invoke(snapshot);
        }
    }

    private sealed class CountingCatalogAggregator(Action onRefresh) : IToolCatalogAggregator
    {
        public event EventHandler<string>? CatalogChanged { add { } remove { } }
        public int GetDiscoveredToolCount(string upstreamSlug) => 0;
        public IReadOnlyList<Tool> GetUpstreamToolsSnapshot(string upstreamSlug) => [];
        public Task<Result<AggregatedProfileCatalog>> GetProfileCatalogAsync(string profileSlug, CancellationToken ct = default) =>
            Task.FromResult(Result<AggregatedProfileCatalog>.Success(
                new AggregatedProfileCatalog(profileSlug, [], new Dictionary<string, ToolRouteEntry>(), [], [])));
        public Task<CallToolResult> CallToolAsync(string profileSlug, string publicToolName, IReadOnlyDictionary<string, JsonElement>? arguments, CancellationToken ct = default) =>
            Task.FromResult(new CallToolResult());
        public Task<ToolCallExecution> CallToolWithMetadataAsync(string profileSlug, string publicToolName, IReadOnlyDictionary<string, JsonElement>? arguments, CancellationToken ct = default) =>
            Task.FromResult(new ToolCallExecution(new CallToolResult(), null, null));
        public Task<UpstreamDiscoveryResult> RefreshUpstreamAsync(string upstreamSlug, CancellationToken ct = default) =>
            Task.FromResult(new UpstreamDiscoveryResult(true, null, null, 0, [], null, null));
        public void EvictUpstream(string upstreamSlug) { }

        public Task RefreshAllAsync(CancellationToken ct = default)
        {
            onRefresh();
            return Task.CompletedTask;
        }
    }

    private sealed class ManualTimeProvider(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class ListLogger<T>(List<string> sink) : ILogger<T>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (sink)
            {
                sink.Add(formatter(state, exception));
            }
        }
    }

    private sealed class StartedHttpResponseFeature : IHttpResponseFeature
    {
        private bool _hasStarted;
        public int StatusCode { get; set; } = StatusCodes.Status200OK;
        public string? ReasonPhrase { get; set; }
        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();
        public Stream Body { get; set; } = Stream.Null;
        public bool HasStarted => Volatile.Read(ref _hasStarted);
        public void MarkStarted() => Volatile.Write(ref _hasStarted, true);
        public void OnStarting(Func<object, Task> callback, object state) { }
        public void OnCompleted(Func<object, Task> callback, object state) { }
    }

    private sealed class TrackingResponseBodyFeature(StartedHttpResponseFeature responseFeature) : IHttpResponseBodyFeature
    {
        private readonly MemoryStream _buffer = new();
        private int _inFlight;
        private int _sawConcurrency;
        private Stream? _stream;
        private PipeWriter? _writer;

        public bool SawConcurrentAccess => Volatile.Read(ref _sawConcurrency) != 0;
        public byte[] CapturedBytes => _buffer.ToArray();
        public Stream Stream => _stream ??= new TrackingStream(this);
        public PipeWriter Writer => _writer ??= PipeWriter.Create(Stream, new StreamPipeWriterOptions(leaveOpen: true));

        public void DisableBuffering() { }
        public Task StartAsync(CancellationToken cancellationToken = default)
        {
            responseFeature.MarkStarted();
            return Task.CompletedTask;
        }
        public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task CompleteAsync() => Task.CompletedTask;

        private async Task WriteCoreAsync(ReadOnlyMemory<byte> data, CancellationToken ct)
        {
            if (Interlocked.Increment(ref _inFlight) > 1)
            {
                Volatile.Write(ref _sawConcurrency, 1);
            }

            try
            {
                await Task.Delay(5, ct).ConfigureAwait(false);
                lock (_buffer)
                {
                    _buffer.Write(data.Span);
                }
            }
            finally
            {
                Interlocked.Decrement(ref _inFlight);
            }
        }

        private async Task FlushCoreAsync(CancellationToken ct)
        {
            if (Interlocked.Increment(ref _inFlight) > 1)
            {
                Volatile.Write(ref _sawConcurrency, 1);
            }

            try
            {
                await Task.Delay(5, ct).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref _inFlight);
            }
        }

        private sealed class TrackingStream(TrackingResponseBodyFeature owner) : Stream
        {
            public override bool CanRead => false;
            public override bool CanSeek => false;
            public override bool CanWrite => true;
            public override long Length => 0;
            public override long Position { get => 0; set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override Task FlushAsync(CancellationToken cancellationToken) => owner.FlushCoreAsync(cancellationToken);
            public override void Write(byte[] buffer, int offset, int count) => owner.WriteCoreAsync(buffer.AsMemory(offset, count), CancellationToken.None).GetAwaiter().GetResult();
            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => owner.WriteCoreAsync(buffer.AsMemory(offset, count), cancellationToken);
            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => new(owner.WriteCoreAsync(buffer, cancellationToken));
            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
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

    private sealed class V030Harness : IAsyncDisposable
    {
        public required WebApplication App { get; init; }
        public required HttpClient PublicClient { get; init; }
        public required HttpClient AdminClient { get; init; }
        public required string PublicBaseUrl { get; init; }
        public required string SessionCookie { get; init; }
        public required string CsrfNonce { get; init; }

        public static async Task<V030Harness> StartAsync(
            string dataDir,
            IDictionary<string, string?>? configValues = null,
            Action<MuaraOptions>? configureOverride = null)
        {
            var envPrev = new Dictionary<string, string?>(StringComparer.Ordinal);
            if (configValues is not null)
            {
                foreach (var (k, v) in configValues)
                {
                    var envKey = k.Replace(":", "__", StringComparison.Ordinal);
                    envPrev[envKey] = Environment.GetEnvironmentVariable(envKey);
                    Environment.SetEnvironmentVariable(envKey, v);
                }
            }

            WebApplication app;
            try
            {
                app = MuaraHostBuilder.Build(
                    args: [],
                    configureOverride: opts =>
                    {
                        opts.DataDirectory = dataDir;
                        opts.Host.PublicBindAddress = "127.0.0.1";
                        opts.Host.PublicPort = 0;
                        opts.Host.AdminBindAddress = "127.0.0.1";
                        opts.Host.AdminPort = 0;
                        opts.Security.OwnerPassphraseHash = PassphraseHasher.Hash(OwnerPassphrase);
                        configureOverride?.Invoke(opts);
                    },
                    enableEphemeralTestPorts: true,
                    suppressDefaultLogging: true);
            }
            finally
            {
                foreach (var (k, prev) in envPrev)
                {
                    Environment.SetEnvironmentVariable(k, prev);
                }
            }

            await app.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
            await app.Services.GetRequiredService<GatewaySettingsProvider>().ReloadAsync();
            await OAuthClientBootstrap.EnsureDefaultClientAsync(
                app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>());
            await app.StartAsync();

            var ports = app.Services.GetRequiredService<BoundPortsState>();
            var publicBaseUrl = $"http://127.0.0.1:{ports.PublicPort}";
            var publicClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
            {
                BaseAddress = new Uri(publicBaseUrl)
            };
            var adminClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{ports.AdminPort}")
            };

            var loginResp = await adminClient.PostAsJsonAsync("/admin/api/auth/login", new { passphrase = OwnerPassphrase });
            var loginRaw = await loginResp.Content.ReadAsStringAsync();
            Assert.True(loginResp.StatusCode == HttpStatusCode.OK, $"Login failed: {(int)loginResp.StatusCode} {loginRaw}");
            var cookie = loginResp.Headers.GetValues("Set-Cookie").First().Split(';')[0];
            var csrf = JsonSerializer.Deserialize<JsonElement>(loginRaw).GetProperty("csrfNonce").GetString()!;

            return new V030Harness
            {
                App = app,
                PublicClient = publicClient,
                AdminClient = adminClient,
                PublicBaseUrl = publicBaseUrl,
                SessionCookie = cookie,
                CsrfNonce = csrf
            };
        }

        public async Task<HttpResponseMessage> SendAdminAsync(HttpMethod method, string path, object? body = null)
        {
            using var req = new HttpRequestMessage(method, path);
            req.Headers.Add("Cookie", SessionCookie);
            if (method != HttpMethod.Get && method != HttpMethod.Head)
            {
                req.Headers.Add(ServerConstants.CsrfHeaderName, CsrfNonce);
            }

            if (body is not null)
            {
                req.Content = JsonContent.Create(body);
            }

            return await AdminClient.SendAsync(req);
        }

        public async ValueTask DisposeAsync()
        {
            PublicClient.Dispose();
            AdminClient.Dispose();
            await App.DisposeAsync();
        }
    }
}

internal static class AdminEventBroadcasterTestExtensions
{
    public static ValueTask DisposeAsyncCompat(this AdminEventBroadcaster broadcaster)
    {
        broadcaster.Dispose();
        return ValueTask.CompletedTask;
    }
}
