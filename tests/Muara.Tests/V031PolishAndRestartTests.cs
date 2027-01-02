using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModelContextProtocol.AspNetCore;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Features.Auth;
using Muara.Server.Features.Settings;
using Muara.Server.Security;
using Muara.Server.Services;
using Xunit;

namespace Muara.Tests;

public sealed class V031PolishAndRestartTests : IDisposable
{
    private const string OwnerPassphrase = "muara-v031-test-passphrase";
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-v031-tests-" + Guid.NewGuid().ToString("N")[..10]);

    public V031PolishAndRestartTests()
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
    public async Task MasterKeyPosture_ReportsConfiguredEnv_ConfiguredFile_AndMissing_WithoutLeakingSecrets()
    {
        var fakeEnvKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var fakeFileKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        // 1. Env override -> "configured (env)" / source "env".
        var envDir = Path.Combine(_tempDir, "mk-env");
        await using (var app = await StartTestAppAsync(envDir, opts => opts.Security.MasterKey = fakeEnvKey))
        {
            var (raw, dto) = await FetchSettingsAsync(app);
            Assert.DoesNotContain(fakeEnvKey, raw, StringComparison.Ordinal);
            var mk = dto.ReadOnlySecurity.Single(r => r.Key == "Security.MasterKey");
            Assert.Equal("configured (env)", mk.Value);
            Assert.Equal("env", mk.Source);
        }

        // 2. Auto-generated / existing master.key on disk -> "configured (file)" / source "file".
        var fileDir = Path.Combine(_tempDir, "mk-file");
        Directory.CreateDirectory(fileDir);
        await File.WriteAllTextAsync(
            Path.Combine(fileDir, MuaraConstants.DefaultMasterKeyFileName),
            fakeFileKey,
            Encoding.UTF8);

        await using (var app = await StartTestAppAsync(fileDir, opts => opts.Security.MasterKey = null))
        {
            var (raw, dto) = await FetchSettingsAsync(app);
            Assert.DoesNotContain(fakeFileKey, raw, StringComparison.Ordinal);
            var mk = dto.ReadOnlySecurity.Single(r => r.Key == "Security.MasterKey");
            Assert.Equal("configured (file)", mk.Value);
            Assert.Equal("file", mk.Source);
        }

        // 3. Auto-generated master.key on fresh data directory -> "configured (file)", and
        //    if neither env nor file exists on disk -> "missing" / source "default".
        var missingDir = Path.Combine(_tempDir, "mk-missing");
        await using (var app = await StartTestAppAsync(missingDir, opts => opts.Security.MasterKey = null))
        {
            var (_, afterBootDto) = await FetchSettingsAsync(app);
            var afterBootMk = afterBootDto.ReadOnlySecurity.Single(r => r.Key == "Security.MasterKey");
            Assert.Equal("configured (file)", afterBootMk.Value);
            Assert.Equal("file", afterBootMk.Source);

            var autoKeyPath = Path.Combine(missingDir, MuaraConstants.DefaultMasterKeyFileName);
            Assert.True(File.Exists(autoKeyPath));
            File.Delete(autoKeyPath);

            var (_, missingDto) = await FetchSettingsAsync(app);
            var mk = missingDto.ReadOnlySecurity.Single(r => r.Key == "Security.MasterKey");
            Assert.Equal("missing", mk.Value);
            Assert.Equal("default", mk.Source);
        }
    }

    [Fact]
    public async Task SystemRestartEndpoint_EnforcesDualPort_Auth_Csrf_Cooldown_AndAuditLog()
    {
        var dataDir = Path.Combine(_tempDir, "restart-guards");
        var time = new MutableTimeProvider(new DateTimeOffset(2027, 1, 2, 12, 0, 0, TimeSpan.Zero));
        var coordinator = new ServerRestartCoordinator(
            cooldown: TimeSpan.FromSeconds(10),
            flushDelay: TimeSpan.Zero,
            timeProvider: time);

        // Intentionally do NOT attach app.Lifetime so the harness stays live to verify 429 + audit rows.
        await using var app = await StartTestAppAsync(dataDir, restartCoordinator: coordinator);
        var ports = app.Services.GetRequiredService<BoundPortsState>();

        using var publicClient = CreateHttpClient(ports.PublicPort);
        using var adminClient = CreateHttpClient(ports.AdminPort);

        // :8200 hard 404.
        var pubResp = await publicClient.PostAsync("/admin/api/system/restart", content: null);
        Assert.Equal(HttpStatusCode.NotFound, pubResp.StatusCode);

        // :8201 unauthenticated 401.
        var unauthResp = await adminClient.PostAsync("/admin/api/system/restart", content: null);
        Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);

        var (cookie, csrf) = await LoginAdminAsync(adminClient);

        // :8201 missing/invalid CSRF 403.
        using (var badCsrf = new HttpRequestMessage(HttpMethod.Post, "/admin/api/system/restart"))
        {
            badCsrf.Headers.Add("Cookie", cookie);
            badCsrf.Headers.Add(ServerConstants.CsrfHeaderName, "invalid-csrf");
            Assert.Equal(HttpStatusCode.Forbidden, (await adminClient.SendAsync(badCsrf)).StatusCode);
        }

        // Fetch current host bootId via GET /admin/api/overview.
        string initialBootId;
        using (var overviewReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/overview"))
        {
            overviewReq.Headers.Add("Cookie", cookie);
            var overviewResp = await adminClient.SendAsync(overviewReq);
            Assert.Equal(HttpStatusCode.OK, overviewResp.StatusCode);
            var overviewJson = await overviewResp.Content.ReadFromJsonAsync<JsonElement>();
            initialBootId = overviewJson.GetProperty("bootId").GetString()!;
            Assert.False(string.IsNullOrWhiteSpace(initialBootId));
            Assert.Equal(ports.BootId, initialBootId);
        }

        // Valid request -> 202 Accepted with previousBootId.
        using (var okReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/system/restart"))
        {
            okReq.Headers.Add("Cookie", cookie);
            okReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);
            var okResp = await adminClient.SendAsync(okReq);
            Assert.Equal(HttpStatusCode.Accepted, okResp.StatusCode);
            var payload = await okResp.Content.ReadFromJsonAsync<JsonElement>();
            Assert.Equal("restarting", payload.GetProperty("status").GetString());
            Assert.Equal(0, payload.GetProperty("restartAfterMs").GetInt32());
            Assert.Equal(initialBootId, payload.GetProperty("previousBootId").GetString());
        }

        Assert.True(coordinator.IsRestartRequested);

        // Immediate repeat while restart is already in-flight -> 409 CONFLICT.
        using (var inFlightReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/system/restart"))
        {
            inFlightReq.Headers.Add("Cookie", cookie);
            inFlightReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);
            var inFlightResp = await adminClient.SendAsync(inFlightReq);
            Assert.Equal(HttpStatusCode.Conflict, inFlightResp.StatusCode);
            Assert.Contains(MuaraConstants.ErrorCodes.Conflict, await inFlightResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        // After host reload consumes the in-flight flag, repeat inside cooldown -> 429 RATE_LIMITED + Retry-After.
        Assert.True(coordinator.ConsumeRestartRequested());
        using (var spamReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/system/restart"))
        {
            spamReq.Headers.Add("Cookie", cookie);
            spamReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);
            var spamResp = await adminClient.SendAsync(spamReq);
            Assert.Equal(HttpStatusCode.TooManyRequests, spamResp.StatusCode);
            Assert.True(spamResp.Headers.TryGetValues("Retry-After", out var retryVals));
            Assert.True(int.Parse(retryVals!.First()) >= 1);
            Assert.Contains(ServerConstants.ErrorCodes.RateLimited, await spamResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        // Verify SQLite audit row recorded system.restart with admin actor.
        var dbFactory = app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();
        var auditRow = await db.AuditLogs
            .AsNoTracking()
            .FirstOrDefaultAsync(a => a.ToolName == ServerConstants.SystemRestartToolName);

        Assert.NotNull(auditRow);
        Assert.Equal(ServerConstants.ActorTypes.Admin, auditRow!.ActorType);
        Assert.Equal(ServerConstants.Decisions.Allow, auditRow.Decision);
        Assert.Equal("Admin Console", auditRow.ActorName);
    }

    [Fact]
    public void ServerRestartCoordinator_EnforcesCooldownAndSingleFlight()
    {
        var time = new MutableTimeProvider(new DateTimeOffset(2027, 1, 2, 12, 0, 0, TimeSpan.Zero));
        var coordinator = new ServerRestartCoordinator(
            cooldown: TimeSpan.FromSeconds(10),
            flushDelay: TimeSpan.FromMilliseconds(250),
            timeProvider: time);

        var r1 = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.Reserved, r1.Outcome);
        Assert.Equal(0, r1.RetryAfterSeconds);
        Assert.Equal(250, r1.RestartAfterMs);
        Assert.True(coordinator.IsRestartRequested);

        // Concurrent request while restart already pending -> AlreadyInProgress (409).
        var r2 = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.AlreadyInProgress, r2.Outcome);
        Assert.Equal(10, r2.RetryAfterSeconds);

        // Consume once on loop boundary.
        Assert.True(coordinator.ConsumeRestartRequested());
        Assert.False(coordinator.ConsumeRestartRequested());

        // Still inside 10s cooldown after 5s -> CooldownActive (429).
        time.Advance(TimeSpan.FromSeconds(5));
        var r3 = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.CooldownActive, r3.Outcome);
        Assert.Equal(5, r3.RetryAfterSeconds);

        // Cooldown elapsed at 10s -> allowed again.
        time.Advance(TimeSpan.FromSeconds(5));
        var r4 = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.Reserved, r4.Outcome);
        Assert.Equal(0, r4.RetryAfterSeconds);
    }

    [Fact]
    public void IsTransientBindConflict_MatchesAddressInUseAndSocketErrorOnly()
    {
        Assert.True(MuaraServerRunner.IsTransientBindConflict(new AddressInUseException("in use")));
        Assert.True(MuaraServerRunner.IsTransientBindConflict(
            new IOException("Failed to bind", new AddressInUseException("in use"))));
        Assert.True(MuaraServerRunner.IsTransientBindConflict(
            new SocketException((int)SocketError.AddressAlreadyInUse)));
        Assert.True(MuaraServerRunner.IsTransientBindConflict(
            new AggregateException(new IOException("outer", new SocketException((int)SocketError.AddressAlreadyInUse)))));

        Assert.False(MuaraServerRunner.IsTransientBindConflict(new InvalidOperationException("bad config")));
        Assert.False(MuaraServerRunner.IsTransientBindConflict(new IOException("disk full")));
        Assert.False(MuaraServerRunner.IsTransientBindConflict(
            new SocketException((int)SocketError.AccessDenied)));
    }

    [Fact]
    public async Task MuaraServerRunner_InProcessRestart_RebindsSamePorts_AndAppliesSessionLimits()
    {
        var dataDir = Path.Combine(_tempDir, "inprocess-reload");
        var publicPort = ReserveFreeLoopbackPort();
        var adminPort = ReserveFreeLoopbackPort();
        while (adminPort == publicPort)
        {
            adminPort = ReserveFreeLoopbackPort();
        }

        var passphraseHash = PassphraseHasher.Hash(OwnerPassphrase);
        var coordinator = new ServerRestartCoordinator(
            cooldown: TimeSpan.FromSeconds(10),
            flushDelay: TimeSpan.FromMilliseconds(50));

        var host0Started = new TaskCompletionSource<WebApplication>(TaskCreationOptions.RunContinuationsAsynchronously);
        var host1Started = new TaskCompletionSource<WebApplication>(TaskCreationOptions.RunContinuationsAsynchronously);

        using var runCts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var runnerTask = MuaraServerRunner.RunServeLoopAsync(
            args: [],
            configureOverride: opts =>
            {
                opts.DataDirectory = dataDir;
                opts.Host.PublicBindAddress = "127.0.0.1";
                opts.Host.PublicPort = publicPort;
                opts.Host.AdminBindAddress = "127.0.0.1";
                opts.Host.AdminPort = adminPort;
                opts.Security.OwnerPassphraseHash = passphraseHash;
            },
            enableEphemeralTestPorts: false,
            suppressDefaultLogging: true,
            restartCoordinator: coordinator,
            onHostStarted: (app, iteration) =>
            {
                if (iteration == 0)
                {
                    host0Started.TrySetResult(app);
                }
                else if (iteration == 1)
                {
                    host1Started.TrySetResult(app);
                }
            },
            cancellationToken: runCts.Token);

        try
        {
            var host0 = await host0Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
            var transport0 = host0.Services.GetRequiredService<IOptions<HttpServerTransportOptions>>().Value;
            Assert.Equal(TimeSpan.FromMinutes(MuaraConstants.DefaultSessionIdleMinutes), transport0.IdleTimeout);
            Assert.Equal(MuaraConstants.DefaultMaxIdleSessionCount, transport0.MaxIdleSessionCount);

            using var adminClient = CreateHttpClient(adminPort);
            var (cookie, csrf) = await LoginAdminAsync(adminClient);

            // Persist restart-required session limit changes.
            using (var putReq = new HttpRequestMessage(HttpMethod.Put, "/admin/api/settings")
            {
                Content = JsonContent.Create(new
                {
                    updates = new Dictionary<string, object>
                    {
                        [SettingKeyRegistry.ProxySessionIdleMinutes] = 45,
                        [SettingKeyRegistry.ProxyMaxIdleSessionCount] = 320
                    }
                })
            })
            {
                putReq.Headers.Add("Cookie", cookie);
                putReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);
                var putResp = await adminClient.SendAsync(putReq);
                Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);
                var afterPut = JsonSerializer.Deserialize<SettingsResponseDto>(
                    await putResp.Content.ReadAsStringAsync(), WebJson)!;
                Assert.True(afterPut.HasPendingRestart);
            }

            // Hold an active SSE connection open across restart to ensure ApplicationStopping closes it promptly.
            using var sseReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/events");
            sseReq.Headers.Add("Cookie", cookie);
            using var sseResp = await adminClient.SendAsync(sseReq, HttpCompletionOption.ResponseHeadersRead);
            Assert.Equal(HttpStatusCode.OK, sseResp.StatusCode);

            // Trigger in-process restart via Admin API and verify previousBootId handshake.
            var bootId0 = host0.Services.GetRequiredService<BoundPortsState>().BootId;
            using (var restartReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/system/restart"))
            {
                restartReq.Headers.Add("Cookie", cookie);
                restartReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);
                var restartResp = await adminClient.SendAsync(restartReq);
                Assert.Equal(HttpStatusCode.Accepted, restartResp.StatusCode);
                var payload = await restartResp.Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(bootId0, payload.GetProperty("previousBootId").GetString());
            }

            // Wait for fresh WebApplication instance (iteration 1) on the exact same ports.
            var host1 = await host1Started.Task.WaitAsync(TimeSpan.FromSeconds(12));
            Assert.NotSame(host0, host1);

            var bootId1 = host1.Services.GetRequiredService<BoundPortsState>().BootId;
            Assert.NotEqual(bootId0, bootId1);

            var transport1 = host1.Services.GetRequiredService<IOptions<HttpServerTransportOptions>>().Value;
            Assert.Equal(TimeSpan.FromMinutes(45), transport1.IdleTimeout);
            Assert.Equal(320, transport1.MaxIdleSessionCount);
            Assert.IsType<BoundedSseEventStreamStore>(transport1.EventStreamStore);

            // Overview on new host reports fresh bootId.
            using (var overviewReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/overview"))
            {
                overviewReq.Headers.Add("Cookie", cookie);
                var overviewResp = await adminClient.SendAsync(overviewReq);
                Assert.Equal(HttpStatusCode.OK, overviewResp.StatusCode);
                var overviewJson = await overviewResp.Content.ReadFromJsonAsync<JsonElement>();
                Assert.Equal(bootId1, overviewJson.GetProperty("bootId").GetString());
            }

            // Existing SQLite admin session stays valid and hasPendingRestart is now cleared.
            using (var getReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/settings"))
            {
                getReq.Headers.Add("Cookie", cookie);
                var getResp = await adminClient.SendAsync(getReq);
                Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
                var afterRestart = JsonSerializer.Deserialize<SettingsResponseDto>(
                    await getResp.Content.ReadAsStringAsync(), WebJson)!;
                Assert.False(afterRestart.HasPendingRestart);
            }

            // Cooldown persists across the in-process reload.
            using (var repeatReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/system/restart"))
            {
                repeatReq.Headers.Add("Cookie", cookie);
                repeatReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);
                var repeatResp = await adminClient.SendAsync(repeatReq);
                Assert.Equal(HttpStatusCode.TooManyRequests, repeatResp.StatusCode);
            }
        }
        finally
        {
            await runCts.CancelAsync();
        }

        var exitCode = await runnerTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(0, exitCode);
    }

    private static async Task<WebApplication> StartTestAppAsync(
        string dataDir,
        Action<MuaraOptions>? configureOverride = null,
        ServerRestartCoordinator? restartCoordinator = null)
    {
        var app = MuaraHostBuilder.Build(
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
            suppressDefaultLogging: true,
            restartCoordinator: restartCoordinator);

        await app.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
        await app.Services.GetRequiredService<GatewaySettingsProvider>().ReloadAsync();
        await OAuthClientBootstrap.EnsureDefaultClientAsync(
            app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>());
        await app.StartAsync();
        return app;
    }

    private static HttpClient CreateHttpClient(int port) =>
        new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{port}")
        };

    private static async Task<(string Cookie, string Csrf)> LoginAdminAsync(HttpClient adminClient)
    {
        var loginResp = await adminClient.PostAsJsonAsync("/admin/api/auth/login", new { passphrase = OwnerPassphrase });
        var loginRaw = await loginResp.Content.ReadAsStringAsync();
        Assert.True(loginResp.StatusCode == HttpStatusCode.OK, $"Login failed: {(int)loginResp.StatusCode} {loginRaw}");
        var cookie = loginResp.Headers.GetValues("Set-Cookie").First().Split(';')[0];
        var csrf = JsonSerializer.Deserialize<JsonElement>(loginRaw).GetProperty("csrfNonce").GetString()!;
        return (cookie, csrf);
    }

    private static async Task<(string Raw, SettingsResponseDto Dto)> FetchSettingsAsync(WebApplication app)
    {
        var ports = app.Services.GetRequiredService<BoundPortsState>();
        using var adminClient = CreateHttpClient(ports.AdminPort);
        var (cookie, _) = await LoginAdminAsync(adminClient);

        using var req = new HttpRequestMessage(HttpMethod.Get, "/admin/api/settings");
        req.Headers.Add("Cookie", cookie);
        var resp = await adminClient.SendAsync(req);
        var raw = await resp.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var dto = JsonSerializer.Deserialize<SettingsResponseDto>(raw, WebJson)!;
        return (raw, dto);
    }

    private static int ReserveFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private sealed class MutableTimeProvider(DateTimeOffset startUtc) : TimeProvider
    {
        private DateTimeOffset _utcNow = startUtc;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
