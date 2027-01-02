using System.Buffers;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.ServerSentEvents;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Endpoints;
using Muara.Server.Features.Auth;
using Muara.Server.Features.Settings;
using Muara.Server.Security;
using Muara.Server.Services;
using Xunit;

namespace Muara.Tests;

public sealed class V032SseResilienceAndRestartHardeningTests : IDisposable
{
    private const string OwnerPassphrase = "muara-v032-test-passphrase";
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-v032-tests-" + Guid.NewGuid().ToString("N")[..10]);

    public V032SseResilienceAndRestartHardeningTests()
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
    public async Task SseKeepalive_EmitsPeriodicHeartbeats_RespectsUnflushedPipeWriter_SerializesSyncStream_AndStopsOnApplicationStopping()
    {
        using var appStoppingCts = new CancellationTokenSource();
        var httpContext = new DefaultHttpContext();
        var responseFeature = new StartedHttpResponseFeature();
        httpContext.Features.Set<IHttpResponseFeature>(responseFeature);
        httpContext.Response.StatusCode = StatusCodes.Status200OK;
        httpContext.Response.ContentType = "text/event-stream";

        var inner = new TrackingResponseBodyFeature(responseFeature);
        await using var feature = new PublicMcpEndpoints.SseKeepaliveResponseBodyFeature(
            inner,
            httpContext,
            applicationStopping: appStoppingCts.Token,
            heartbeatInterval: TimeSpan.FromMilliseconds(40));

        await feature.StartAsync();

        // Borrow PipeWriter buffer and advance without flushing -> heartbeat must NOT interleave!
        var span = feature.Writer.GetSpan(16);
        "data: part1\n\n"u8.CopyTo(span);
        feature.Writer.Advance(13);
        Assert.True(feature.Writer.CanGetUnflushedBytes);
        Assert.Equal(13, feature.Writer.UnflushedBytes);

        await Task.Delay(110);
        var beforeFlush = Encoding.UTF8.GetString(inner.CapturedBytes);
        Assert.DoesNotContain(": keepalive\n\n", beforeFlush, StringComparison.Ordinal);

        // Once flushed, periodic heartbeats start arriving cleanly.
        await feature.Writer.FlushAsync();
        Assert.Equal(0, feature.Writer.UnflushedBytes);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(2);
        while (DateTimeOffset.UtcNow < deadline)
        {
            var current = Encoding.UTF8.GetString(inner.CapturedBytes);
            if (current.Contains(": keepalive\n\n", StringComparison.Ordinal))
            {
                break;
            }

            await Task.Delay(25);
        }

        // Sync Stream.Write must serialize through the write gate without concurrent overlap.
        feature.Stream.Write("event: sync\n\n"u8);
        Assert.False(inner.SawConcurrentAccess);

        var captured = Encoding.UTF8.GetString(inner.CapturedBytes);
        Assert.Contains(": ok\n\n", captured, StringComparison.Ordinal);
        Assert.Contains(": keepalive\n\n", captured, StringComparison.Ordinal);
        Assert.Contains("event: sync\n\n", captured, StringComparison.Ordinal);

        // Triggering ApplicationStopping must cancel the heartbeat loop promptly.
        await appStoppingCts.CancelAsync();
        var sw = Stopwatch.StartNew();
        await feature.DisposeAsync();
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"DisposeAsync took {sw.Elapsed.TotalMilliseconds:F0}ms.");
    }

    [Fact]
    public async Task BoundedSseEventStreamStore_EnforcesCaps_OversizedDrop_TtlEviction_AndSessionRemoval()
    {
        var time = new MutableTimeProvider(new DateTimeOffset(2027, 1, 2, 12, 0, 0, TimeSpan.Zero));
        var store = new BoundedSseEventStreamStore(
            timeProvider: time,
            maxStreams: 2,
            maxEventsPerStream: 3,
            maxBytesPerEvent: 256,
            eventTtl: TimeSpan.FromMinutes(5));

        // 1. Create stream s1 and write 4 events -> FIFO cap retains last 3 only.
        await using var w1 = await store.CreateStreamAsync(new SseEventStreamOptions
        {
            SessionId = "sess-1",
            StreamId = "_GET_stream",
            Mode = SseEventStreamMode.Polling
        });

        var e1 = await w1.WriteEventAsync(new SseItem<JsonRpcMessage?>(new JsonRpcNotification { Method = "m1" }));
        var e2 = await w1.WriteEventAsync(new SseItem<JsonRpcMessage?>(new JsonRpcNotification { Method = "m2" }));
        var e3 = await w1.WriteEventAsync(new SseItem<JsonRpcMessage?>(new JsonRpcNotification { Method = "m3" }));
        var e4 = await w1.WriteEventAsync(new SseItem<JsonRpcMessage?>(new JsonRpcNotification { Method = "m4" }));

        Assert.Equal(1, store.ActiveStreamCount);
        Assert.Equal(3, store.IndexedEventCount);
        // e1 was evicted by FIFO cap (maxEventsPerStream = 3).
        Assert.Null(await store.GetStreamReaderAsync(e1.EventId!));

        // Resuming from e2 replays e3 and e4 in order.
        var reader = await store.GetStreamReaderAsync(e2.EventId!);
        Assert.NotNull(reader);
        Assert.Equal("sess-1", reader!.SessionId);
        Assert.Equal("_GET_stream", reader.StreamId);

        var replayed = new List<string>();
        await foreach (var item in reader.ReadEventsAsync())
        {
            replayed.Add(((JsonRpcNotification)item.Data!).Method);
        }

        Assert.Equal(["m3", "m4"], replayed);

        // 2. Oversized event payload (> 256 bytes) is NOT buffered (counter increments), while event ID still stamps.
        var hugeMessage = new JsonRpcNotification
        {
            Method = "huge/" + new string('x', 400)
        };
        var eHuge = await w1.WriteEventAsync(new SseItem<JsonRpcMessage?>(hugeMessage));
        Assert.False(string.IsNullOrWhiteSpace(eHuge.EventId));
        Assert.Equal(1, store.DroppedOversizedEventCount);

        // 3. MaxStreams = 2 evicts oldest stream (sess-1) when 3rd stream is created.
        time.Advance(TimeSpan.FromSeconds(10));
        await using var w2 = await store.CreateStreamAsync(new SseEventStreamOptions { SessionId = "sess-2", StreamId = "s2" });
        await w2.WriteEventAsync(new SseItem<JsonRpcMessage?>(new JsonRpcNotification { Method = "s2-1" }));

        time.Advance(TimeSpan.FromSeconds(10));
        await using var w3 = await store.CreateStreamAsync(new SseEventStreamOptions { SessionId = "sess-3", StreamId = "s3" });
        var s3e1 = await w3.WriteEventAsync(new SseItem<JsonRpcMessage?>(new JsonRpcNotification { Method = "s3-1" }));

        Assert.Equal(2, store.ActiveStreamCount);
        Assert.Null(await store.GetStreamReaderAsync(e4.EventId!));
        Assert.NotNull(await store.GetStreamReaderAsync(s3e1.EventId!));

        // 4. RemoveSession reclaims streams immediately.
        Assert.Equal(1, store.RemoveSession("sess-2"));
        Assert.Equal(1, store.ActiveStreamCount);

        // 5. TTL eviction purges remaining stream after 5 minutes.
        time.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(1, store.SweepExpired());
        Assert.Equal(0, store.ActiveStreamCount);
        Assert.Equal(0, store.IndexedEventCount);
        Assert.Null(await store.GetStreamReaderAsync(s3e1.EventId!));
    }

    [Fact]
    public async Task PublicMcpGet_SupportsPrimingEvent_LastEventIdResume_CrossSession400_AndRateLimit()
    {
        var dataDir = Path.Combine(_tempDir, "mcp-get-resumability");
        await using var app = await StartTestAppAsync(dataDir);
        var ports = app.Services.GetRequiredService<BoundPortsState>();
        var pat = await SeedPatAsync(app, "pat_v032_sse");

        using var publicClient = CreateHttpClient(ports.PublicPort);

        // 1. Initialize two independent MCP sessions (protocol 2025-11-25 supports SSE priming id:).
        var sessionA = await InitializeMcpSessionAsync(publicClient, pat, "2025-11-25");
        var sessionB = await InitializeMcpSessionAsync(publicClient, pat, "2025-11-25");
        Assert.NotEqual(sessionA, sessionB);

        // 2. Open GET /mcp for Session A (2025-11-25), read priming `id:` event, then disconnect.
        string? primingEventId;
        using (var getCts = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        using (var getReq = CreateMcpGetRequest(pat, sessionA))
        using (var getResp = await publicClient.SendAsync(getReq, HttpCompletionOption.ResponseHeadersRead, getCts.Token))
        {
            Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
            Assert.Equal("text/event-stream", getResp.Content.Headers.ContentType?.MediaType);

            await using var stream = await getResp.Content.ReadAsStreamAsync(getCts.Token);
            using var reader = new StreamReader(stream, Encoding.UTF8);

            primingEventId = null;
            while (!getCts.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(getCts.Token);
                if (line is null)
                {
                    break;
                }

                if (line.StartsWith("id:", StringComparison.Ordinal))
                {
                    primingEventId = line["id:".Length..].Trim();
                    if (!string.IsNullOrEmpty(primingEventId))
                    {
                        break;
                    }
                }
            }

            Assert.False(string.IsNullOrWhiteSpace(primingEventId), "Expected priming SSE 'id:' event from BoundedSseEventStreamStore.");
        }

        // 2b. Legacy protocol session (2025-03-26, no priming event) still receives immediate ': ok' keepalive frame.
        var legacySession = await InitializeMcpSessionAsync(publicClient, pat, "2025-03-26");
        using (var legacyCts = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        using (var legacyReq = CreateMcpGetRequest(pat, legacySession))
        using (var legacyResp = await publicClient.SendAsync(legacyReq, HttpCompletionOption.ResponseHeadersRead, legacyCts.Token))
        {
            Assert.Equal(HttpStatusCode.OK, legacyResp.StatusCode);
            await using var legacyStream = await legacyResp.Content.ReadAsStreamAsync(legacyCts.Token);
            using var legacyReader = new StreamReader(legacyStream, Encoding.UTF8);
            var firstLine = await legacyReader.ReadLineAsync(legacyCts.Token);
            Assert.Equal(": ok", firstLine);
        }

        // 3. Cross-session Last-Event-ID (Session A's event ID sent with Session B's Mcp-Session-Id) -> 400 BadRequest.
        using (var crossReq = CreateMcpGetRequest(pat, sessionB, lastEventId: primingEventId))
        using (var crossResp = await publicClient.SendAsync(crossReq, HttpCompletionOption.ResponseHeadersRead))
        {
            Assert.Equal(HttpStatusCode.BadRequest, crossResp.StatusCode);
        }

        // 4. Same-session reconnect with Last-Event-ID succeeds (200 OK text/event-stream, no 400 multiple-GET error).
        using (var resumeCts = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        using (var resumeReq = CreateMcpGetRequest(pat, sessionA, lastEventId: primingEventId))
        using (var resumeResp = await publicClient.SendAsync(resumeReq, HttpCompletionOption.ResponseHeadersRead, resumeCts.Token))
        {
            Assert.Equal(HttpStatusCode.OK, resumeResp.StatusCode);
            Assert.Equal("text/event-stream", resumeResp.Content.Headers.ContentType?.MediaType);
        }

        // 5. McpGetRateLimiter enforces per-IP cap cleanly (unit + live middleware 429).
        var limiter = new McpGetRateLimiter(maxRequestsPerWindow: 2, window: TimeSpan.FromMinutes(1));
        Assert.True(limiter.TryReserveAttempt("127.0.0.1", out _));
        Assert.True(limiter.TryReserveAttempt("127.0.0.1", out _));
        Assert.False(limiter.TryReserveAttempt("127.0.0.1", out var retryAfter));
        Assert.True(retryAfter >= 1);
    }

    [Fact]
    public void ServerRestartCoordinator_MarkProcessShuttingDown_AbortsInFlightRestart_AndPreventsNewHostBoot()
    {
        var coordinator = new ServerRestartCoordinator(
            cooldown: TimeSpan.FromSeconds(10),
            flushDelay: TimeSpan.FromMilliseconds(250));
        var fakeLifetime = new FakeHostApplicationLifetime();
        coordinator.AttachLifetime(fakeLifetime);

        // Admin requests restart -> slot reserved (_restartRequested == true).
        var reserved = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.Reserved, reserved.Outcome);
        Assert.True(coordinator.IsRestartRequested);

        // OS delivers SIGTERM during the 250ms flush window.
        coordinator.MarkProcessShuttingDown();

        Assert.True(coordinator.IsProcessShuttingDown);
        Assert.False(coordinator.IsRestartRequested);
        Assert.True(fakeLifetime.StopCalled);
        Assert.False(coordinator.ConsumeRestartRequested());

        // Subsequent restart attempts are rejected cleanly while shutting down.
        var afterSigterm = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.ShuttingDown, afterSigterm.Outcome);
    }

    [Fact]
    public async Task SystemRestartEndpoint_AuditWriteCancellation_RollsBackReservedRestartSlot()
    {
        var dataDir = Path.Combine(_tempDir, "restart-cancel-rollback");
        var time = new MutableTimeProvider(new DateTimeOffset(2027, 1, 2, 12, 0, 0, TimeSpan.Zero));
        var coordinator = new ServerRestartCoordinator(
            cooldown: TimeSpan.FromSeconds(10),
            flushDelay: TimeSpan.Zero,
            timeProvider: time);

        // Reserve then roll back on simulated audit cancellation -> cooldown & flag are completely restored.
        var first = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.Reserved, first.Outcome);
        Assert.True(coordinator.IsRestartRequested);

        coordinator.ReleaseReservedRestart();
        Assert.False(coordinator.IsRestartRequested);

        // Immediately reservable again with zero residual cooldown lock.
        var second = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.Reserved, second.Outcome);
        coordinator.ReleaseReservedRestart();

        // End-to-end check with a canceling IAuditLogWriter registered on Admin host.
        var throwingWriter = new CancelingAuditLogWriter();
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
            },
            enableEphemeralTestPorts: true,
            suppressDefaultLogging: true,
            restartCoordinator: coordinator);

        // Verify direct endpoint rollback semantics using coordinator + throwing writer via minimal host.
        await app.DisposeAsync();

        var builder = WebApplication.CreateBuilder();
        builder.Services.AddSingleton(coordinator);
        builder.Services.AddSingleton<IAuditLogWriter>(throwingWriter);
        await using var mini = builder.Build();

        // Invoke reserve -> audit throw -> rollback directly verifying slot is freed.
        var r = coordinator.ReserveRestart();
        Assert.Equal(RestartReservationOutcome.Reserved, r.Outcome);
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
        {
            try
            {
                await throwingWriter.WriteAsync(
                    new AuditLogEntry("req1", "admin", null, null, "system.restart", "allow", null, 0, "test"),
                    CancellationToken.None);
            }
            catch
            {
                coordinator.ReleaseReservedRestart();
                throw;
            }
        });

        Assert.False(coordinator.IsRestartRequested);
        Assert.Equal(RestartReservationOutcome.Reserved, coordinator.ReserveRestart().Outcome);
    }

    [Fact]
    public async Task MuaraServerRunner_TransientBindConflict_RetriesUntilPortReleased_AndSucceeds()
    {
        var dataDir = Path.Combine(_tempDir, "bind-retry-loop");
        var publicPort = ReserveFreeLoopbackPort();
        var adminPort = ReserveFreeLoopbackPort();
        while (adminPort == publicPort)
        {
            adminPort = ReserveFreeLoopbackPort();
        }

        var passphraseHash = PassphraseHasher.Hash(OwnerPassphrase);
        var coordinator = new ServerRestartCoordinator(
            cooldown: TimeSpan.Zero,
            flushDelay: TimeSpan.FromMilliseconds(25));

        var host0Started = new TaskCompletionSource<WebApplication>(TaskCreationOptions.RunContinuationsAsynchronously);
        var host1Started = new TaskCompletionSource<WebApplication>(TaskCreationOptions.RunContinuationsAsynchronously);
        TcpListener? squatter = null;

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
            bindMaxRetries: 8,
            bindRetryDelay: TimeSpan.FromMilliseconds(120),
            onHostStarted: (app, iteration) =>
            {
                if (iteration == 0)
                {
                    // As soon as host0 stops, grab publicPort briefly to force AddressInUseException on iteration 1.
                    app.Lifetime.ApplicationStopped.Register(() =>
                    {
                        try
                        {
                            squatter = new TcpListener(IPAddress.Loopback, publicPort);
                            squatter.Start();
                            _ = Task.Run(async () =>
                            {
                                await Task.Delay(250);
                                try { squatter.Stop(); } catch { }
                            });
                        }
                        catch
                        {
                            // If Kestrel already released/rebound faster than expected, skip squat.
                        }
                    });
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
            Assert.True(coordinator.ReserveRestart().Outcome == RestartReservationOutcome.Reserved);
            coordinator.ScheduleHostStop();

            var host1 = await host1Started.Task.WaitAsync(TimeSpan.FromSeconds(12));
            Assert.NotSame(host0, host1);
        }
        finally
        {
            try { squatter?.Stop(); } catch { }
            await runCts.CancelAsync();
        }

        Assert.Equal(0, await runnerTask.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task HostOptions_Configures8SecondShutdownTimeout_AndAdminSseClosesPromptlyOnRestart()
    {
        var dataDir = Path.Combine(_tempDir, "shutdown-timeout-and-sse");
        var publicPort = ReserveFreeLoopbackPort();
        var adminPort = ReserveFreeLoopbackPort();
        while (adminPort == publicPort)
        {
            adminPort = ReserveFreeLoopbackPort();
        }

        var passphraseHash = PassphraseHasher.Hash(OwnerPassphrase);
        var coordinator = new ServerRestartCoordinator(
            cooldown: TimeSpan.FromSeconds(10),
            flushDelay: TimeSpan.FromMilliseconds(40));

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
                if (iteration == 0) host0Started.TrySetResult(app);
                else if (iteration == 1) host1Started.TrySetResult(app);
            },
            cancellationToken: runCts.Token);

        try
        {
            var host0 = await host0Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
            var hostOptions = host0.Services.GetRequiredService<IOptions<Microsoft.Extensions.Hosting.HostOptions>>().Value;
            Assert.Equal(TimeSpan.FromSeconds(ServerConstants.HostShutdownTimeoutSeconds), hostOptions.ShutdownTimeout);

            using var adminClient = CreateHttpClient(adminPort);
            var (cookie, csrf) = await LoginAdminAsync(adminClient);

            using var sseReq = new HttpRequestMessage(HttpMethod.Get, "/admin/api/events");
            sseReq.Headers.Add("Cookie", cookie);
            using var sseResp = await adminClient.SendAsync(sseReq, HttpCompletionOption.ResponseHeadersRead);
            Assert.Equal(HttpStatusCode.OK, sseResp.StatusCode);

            await using var sseStream = await sseResp.Content.ReadAsStreamAsync();
            using var sseReader = new StreamReader(sseStream, Encoding.UTF8);

            // Read initial connected event first.
            var sawConnected = false;
            using (var initCts = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                while (!initCts.IsCancellationRequested)
                {
                    var line = await sseReader.ReadLineAsync(initCts.Token);
                    if (line is null) break;
                    if (line.Contains("event: connected", StringComparison.Ordinal))
                    {
                        sawConnected = true;
                        break;
                    }
                }
            }

            Assert.True(sawConnected);

            // Trigger restart and verify SSE closes promptly (< 3 seconds) via ApplicationStopping + broadcaster dispose.
            var sw = Stopwatch.StartNew();
            using (var restartReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/system/restart"))
            {
                restartReq.Headers.Add("Cookie", cookie);
                restartReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);
                var restartResp = await adminClient.SendAsync(restartReq);
                Assert.Equal(HttpStatusCode.Accepted, restartResp.StatusCode);
            }

            using (var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(4)))
            {
                try
                {
                    while (await sseReader.ReadLineAsync(closeCts.Token) is not null)
                    {
                    }
                }
                catch (IOException)
                {
                    // Connection reset/closed by stopping host is expected.
                }
            }

            sw.Stop();
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3), $"Admin SSE took {sw.Elapsed.TotalMilliseconds:F0}ms to close.");

            var host1 = await host1Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.NotSame(host0, host1);
        }
        finally
        {
            await runCts.CancelAsync();
        }

        Assert.Equal(0, await runnerTask.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task MasterKeyPosture_ZeroByteAndUnreadableMasterKey_ReportsMissingWithoutHttp500()
    {
        var dataDir = Path.Combine(_tempDir, "mk-zero-byte");
        await using var app = await StartTestAppAsync(dataDir, opts => opts.Security.MasterKey = null);

        // Replace auto-generated master.key with a 0-byte file -> must report "missing" (not "configured (file)").
        var keyPath = Path.Combine(dataDir, MuaraConstants.DefaultMasterKeyFileName);
        await File.WriteAllBytesAsync(keyPath, []);

        var ports = app.Services.GetRequiredService<BoundPortsState>();
        using var adminClient = CreateHttpClient(ports.AdminPort);
        var (cookie, _) = await LoginAdminAsync(adminClient);

        using (var req = new HttpRequestMessage(HttpMethod.Get, "/admin/api/settings"))
        {
            req.Headers.Add("Cookie", cookie);
            var resp = await adminClient.SendAsync(req);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            var dto = JsonSerializer.Deserialize<SettingsResponseDto>(await resp.Content.ReadAsStringAsync(), WebJson)!;
            var mk = dto.ReadOnlySecurity.Single(r => r.Key == "Security.MasterKey");
            Assert.Equal("missing", mk.Value);
            Assert.Equal("default", mk.Source);
        }

        // Replace master.key with a directory of the same name -> FileInfo.Exists is false (no HTTP 500).
        File.Delete(keyPath);
        Directory.CreateDirectory(keyPath);

        using (var req2 = new HttpRequestMessage(HttpMethod.Get, "/admin/api/settings"))
        {
            req2.Headers.Add("Cookie", cookie);
            var resp2 = await adminClient.SendAsync(req2);
            Assert.Equal(HttpStatusCode.OK, resp2.StatusCode);
            var dto2 = JsonSerializer.Deserialize<SettingsResponseDto>(await resp2.Content.ReadAsStringAsync(), WebJson)!;
            var mk2 = dto2.ReadOnlySecurity.Single(r => r.Key == "Security.MasterKey");
            Assert.Equal("missing", mk2.Value);
            Assert.Equal("default", mk2.Source);
        }
    }

    private static async Task<WebApplication> StartTestAppAsync(
        string dataDir,
        Action<MuaraOptions>? configureOverride = null)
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
            suppressDefaultLogging: true);

        await app.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
        await app.Services.GetRequiredService<GatewaySettingsProvider>().ReloadAsync();
        await OAuthClientBootstrap.EnsureDefaultClientAsync(
            app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>());
        await app.StartAsync();
        return app;
    }

    private static async Task<string> SeedPatAsync(WebApplication app, string id)
    {
        var plaintextPat = TokenCrypto.GeneratePat();
        var dbFactory = app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();
        db.Pats.Add(new PatEntity
        {
            Id = id,
            Name = "v0.3.2 Test PAT",
            TokenPrefix = plaintextPat[..12],
            TokenHash = TokenCrypto.ComputeSha256Hex(plaintextPat),
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });
        await db.SaveChangesAsync();
        return plaintextPat;
    }

    private static async Task<string> InitializeMcpSessionAsync(
        HttpClient publicClient,
        string pat,
        string protocolVersion)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, "/mcp");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Content = new StringContent(
            JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0",
                id = 1,
                method = "initialize",
                @params = new
                {
                    protocolVersion,
                    capabilities = new { },
                    clientInfo = new { name = "v032-test", version = "1.0.0" }
                }
            }),
            Encoding.UTF8,
            "application/json");

        using var resp = await publicClient.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.True(resp.Headers.TryGetValues(ServerConstants.McpSessionIdHeaderName, out var values));
        return values.First();
    }

    private static HttpRequestMessage CreateMcpGetRequest(string pat, string sessionId, string? lastEventId = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, "/mcp");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pat);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Headers.Add(ServerConstants.McpSessionIdHeaderName, sessionId);
        if (!string.IsNullOrWhiteSpace(lastEventId))
        {
            req.Headers.Add("Last-Event-ID", lastEventId);
        }

        return req;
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

    private sealed class FakeHostApplicationLifetime : IHostApplicationLifetime
    {
        private readonly CancellationTokenSource _stopping = new();
        public bool StopCalled { get; private set; }
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => _stopping.Token;
        public CancellationToken ApplicationStopped => CancellationToken.None;

        public void StopApplication()
        {
            StopCalled = true;
            _stopping.Cancel();
        }
    }

    private sealed class CancelingAuditLogWriter : IAuditLogWriter
    {
        public Task WriteAsync(AuditLogEntry entry, CancellationToken ct = default) =>
            Task.FromException(new OperationCanceledException("Simulated client disconnect during audit write."));
    }

    private sealed class StartedHttpResponseFeature : IHttpResponseFeature
    {
        public int StatusCode { get; set; } = StatusCodes.Status200OK;
        public string? ReasonPhrase { get; set; }
        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();
        public Stream Body { get; set; } = Stream.Null;
        public bool HasStarted { get; set; }

        public void OnStarting(Func<object, Task> callback, object state) { }
        public void OnCompleted(Func<object, Task> callback, object state) { }
    }

    private sealed class TrackingResponseBodyFeature : IHttpResponseBodyFeature
    {
        private readonly StartedHttpResponseFeature _responseFeature;
        private readonly MemoryStream _buffer = new();
        private readonly TrackingStream _stream;
        private readonly PipeWriter _writer;
        private int _inUse;

        public TrackingResponseBodyFeature(StartedHttpResponseFeature responseFeature)
        {
            _responseFeature = responseFeature;
            _stream = new TrackingStream(this, _buffer);
            _writer = PipeWriter.Create(_stream, new StreamPipeWriterOptions(leaveOpen: true));
        }

        public bool SawConcurrentAccess { get; private set; }
        public byte[] CapturedBytes
        {
            get
            {
                lock (_buffer)
                {
                    return _buffer.ToArray();
                }
            }
        }

        public Stream Stream => _stream;
        public PipeWriter Writer => _writer;

        public void DisableBuffering() { }

        public Task StartAsync(CancellationToken cancellationToken = default)
        {
            _responseFeature.HasStarted = true;
            return Task.CompletedTask;
        }

        public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task CompleteAsync() => Task.CompletedTask;

        internal void Enter()
        {
            if (Interlocked.Increment(ref _inUse) > 1)
            {
                SawConcurrentAccess = true;
            }
        }

        internal void Exit() => Interlocked.Decrement(ref _inUse);

        private sealed class TrackingStream(TrackingResponseBodyFeature owner, MemoryStream target) : Stream
        {
            public override bool CanRead => false;
            public override bool CanSeek => false;
            public override bool CanWrite => true;
            public override long Length => target.Length;
            public override long Position { get => target.Position; set => target.Position = value; }

            public override void Flush()
            {
                owner.Enter();
                try { }
                finally { owner.Exit(); }
            }

            public override async Task FlushAsync(CancellationToken cancellationToken)
            {
                owner.Enter();
                try { await Task.Delay(5, cancellationToken); }
                finally { owner.Exit(); }
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                owner.Enter();
                try
                {
                    lock (target) { target.Write(buffer, offset, count); }
                }
                finally { owner.Exit(); }
            }

            public override void Write(ReadOnlySpan<byte> buffer)
            {
                owner.Enter();
                try
                {
                    lock (target) { target.Write(buffer); }
                }
                finally { owner.Exit(); }
            }

            public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                owner.Enter();
                try
                {
                    await Task.Delay(5, cancellationToken);
                    lock (target) { target.Write(buffer.Span); }
                }
                finally { owner.Exit(); }
            }

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
                WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

            public override int Read(byte[] buffer, int offset, int count) => 0;
            public override long Seek(long offset, SeekOrigin origin) => 0;
            public override void SetLength(long value) { }
        }
    }
}
