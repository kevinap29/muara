using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Proxy;
using Muara.Server.Security;
using Muara.Server.Services;

namespace Muara.Server.Endpoints;

public sealed record McpRequestAuthContext(
    string ActorType,
    string ProfileSlug,
    string RequestId,
    string? ClientId = null,
    string? ActorName = null);

public static class PublicMcpEndpoints
{
    public static IApplicationBuilder UsePublicMcpAuth(this IApplicationBuilder app)
    {
        return app.Use(async (context, next) =>
        {
            var path = context.Request.Path.Value ?? "/";
            if (!TryExtractMcpProfile(path, out var profileSlug))
            {
                await next(context).ConfigureAwait(false);
                return;
            }

            var options = context.RequestServices.GetRequiredService<IOptions<MuaraOptions>>().Value;
            var boundPorts = context.RequestServices.GetRequiredService<BoundPortsState>();
            var dbContextFactory = context.RequestServices.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
            var sessionRegistry = context.RequestServices.GetRequiredService<McpSessionRegistry>();

            var baseUrl = OAuthEndpoints.ResolvePublicBaseUrl(options, boundPorts);
            var resourceMetadataUrl =
                string.Equals(profileSlug, MuaraConstants.DefaultProfileSlug, StringComparison.Ordinal) ||
                !ServerConstants.IsSafeProfileSlug(profileSlug)
                    ? $"{baseUrl}/.well-known/oauth-protected-resource"
                    : $"{baseUrl}/.well-known/oauth-protected-resource/mcp/{profileSlug}";

            var authHeader = context.Request.Headers.Authorization;
            if (authHeader.Count != 1)
            {
                await WriteUnauthorizedAsync(context, resourceMetadataUrl).ConfigureAwait(false);
                return;
            }

            var rawHeader = authHeader[0] ?? string.Empty;
            if (!rawHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                await WriteUnauthorizedAsync(context, resourceMetadataUrl).ConfigureAwait(false);
                return;
            }

            var rawToken = rawHeader["Bearer ".Length..].Trim();
            if (string.IsNullOrEmpty(rawToken))
            {
                await WriteUnauthorizedAsync(context, resourceMetadataUrl).ConfigureAwait(false);
                return;
            }

            var now = DateTimeOffset.UtcNow;
            var tokenHash = TokenCrypto.ComputeSha256Hex(rawToken);
            string actorType;
            string? pinnedProfileSlug;
            string? clientId;
            string? actorName;

            await using var db = await dbContextFactory.CreateDbContextAsync(context.RequestAborted).ConfigureAwait(false);

            if (rawToken.StartsWith(MuaraConstants.TokenPrefixes.PatLive, StringComparison.Ordinal))
            {
                var pat = await db.Pats
                    .AsNoTracking()
                    .FirstOrDefaultAsync(p => p.TokenHash == tokenHash, context.RequestAborted)
                    .ConfigureAwait(false);

                if (pat is null ||
                    pat.RevokedUtc is not null ||
                    (pat.ExpiresUtc is not null &&
                     (!DateTimeOffset.TryParse(pat.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var patExpiry) ||
                      patExpiry <= now)))
                {
                    await WriteUnauthorizedAsync(context, resourceMetadataUrl).ConfigureAwait(false);
                    return;
                }

                actorType = ServerConstants.ActorTypes.Pat;
                pinnedProfileSlug = pat.ProfileSlug;
                clientId = pat.Id;
                actorName = pat.Name;

                // Throttle last_used_utc writes to avoid SQLite write-lock bursts under concurrent MCP calls.
                var shouldUpdateLastUsed =
                    pat.LastUsedUtc is null ||
                    !DateTimeOffset.TryParse(pat.LastUsedUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var lastUsed) ||
                    (now - lastUsed).TotalSeconds >= ServerConstants.PatLastUsedThrottleSeconds;

                if (shouldUpdateLastUsed)
                {
                    var nowIso = now.ToString("O", CultureInfo.InvariantCulture);
                    await db.Pats
                        .Where(p => p.Id == pat.Id)
                        .ExecuteUpdateAsync(
                            setters => setters.SetProperty(p => p.LastUsedUtc, nowIso),
                            context.RequestAborted)
                        .ConfigureAwait(false);
                }
            }
            else if (rawToken.StartsWith(MuaraConstants.TokenPrefixes.OAuthAccess, StringComparison.Ordinal))
            {
                var accessToken = await db.OAuthTokens
                    .AsNoTracking()
                    .FirstOrDefaultAsync(
                        t => t.TokenHash == tokenHash && t.TokenType == ServerConstants.TokenTypes.Access,
                        context.RequestAborted)
                    .ConfigureAwait(false);

                if (accessToken is null ||
                    accessToken.RevokedUtc is not null ||
                    !DateTimeOffset.TryParse(accessToken.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var tokenExpiry) ||
                    tokenExpiry <= now)
                {
                    await WriteUnauthorizedAsync(context, resourceMetadataUrl).ConfigureAwait(false);
                    return;
                }

                var clientMeta = await db.OAuthClients
                    .AsNoTracking()
                    .Where(c => c.ClientId == accessToken.ClientId && c.RevokedUtc == null)
                    .Select(c => new { c.ExpiresUtc, c.ClientName })
                    .FirstOrDefaultAsync(context.RequestAborted)
                    .ConfigureAwait(false);

                if (clientMeta is null || OAuthEndpoints.IsExpiredUtc(clientMeta.ExpiresUtc, now))
                {
                    await WriteUnauthorizedAsync(context, resourceMetadataUrl).ConfigureAwait(false);
                    return;
                }

                actorType = ServerConstants.ActorTypes.OAuth;
                pinnedProfileSlug = accessToken.ProfileSlug;
                clientId = accessToken.ClientId;
                actorName = clientMeta.ClientName;
            }
            else
            {
                await WriteUnauthorizedAsync(context, resourceMetadataUrl).ConfigureAwait(false);
                return;
            }

            var profileExists = await db.Profiles
                .AsNoTracking()
                .AnyAsync(p => p.Slug == profileSlug, context.RequestAborted)
                .ConfigureAwait(false);

            if (!profileExists)
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                await context.Response.WriteAsJsonAsync(
                    new
                    {
                        errorCode = MuaraConstants.ErrorCodes.ProfileNotFound,
                        message = $"Profile '{profileSlug}' was not found."
                    },
                    context.RequestAborted).ConfigureAwait(false);
                return;
            }

            if (pinnedProfileSlug is not null &&
                !string.Equals(pinnedProfileSlug, profileSlug, StringComparison.Ordinal))
            {
                context.Response.Headers.WWWAuthenticate = "Bearer error=\"insufficient_scope\"";
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(
                    new
                    {
                        errorCode = MuaraConstants.ErrorCodes.ProfileScopeMismatch,
                        message = "Token is not scoped for this profile."
                    },
                    context.RequestAborted).ConfigureAwait(false);
                return;
            }

            var requestSessionId = context.Request.Headers[ServerConstants.McpSessionIdHeaderName].FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(requestSessionId) &&
                !sessionRegistry.ValidateSessionProfile(requestSessionId, profileSlug))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(
                    new
                    {
                        errorCode = MuaraConstants.ErrorCodes.ProfileScopeMismatch,
                        message = "Session is bound to a different profile."
                    },
                    context.RequestAborted).ConfigureAwait(false);
                return;
            }

            context.Items[ServerConstants.ProfileSlugItemKey] = profileSlug;
            context.Items[ServerConstants.AuthContextItemKey] = new McpRequestAuthContext(
                actorType,
                profileSlug,
                context.TraceIdentifier,
                clientId,
                actorName);

            IHttpResponseBodyFeature? originalBodyFeature = null;
            SseKeepaliveResponseBodyFeature? keepaliveFeature = null;
            if (HttpMethods.IsGet(context.Request.Method))
            {
                var getRateLimiter = context.RequestServices.GetService<McpGetRateLimiter>();
                if (getRateLimiter is not null)
                {
                    var ipKey = ClientIpResolver.ResolveClientIpKey(context, options.Host);
                    if (!getRateLimiter.TryReserveAttempt(ipKey, out var retryAfterSeconds))
                    {
                        context.Response.Headers.RetryAfter = retryAfterSeconds.ToString(CultureInfo.InvariantCulture);
                        context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                        await context.Response.WriteAsJsonAsync(
                            new
                            {
                                errorCode = ServerConstants.ErrorCodes.RateLimited,
                                message = $"Too many MCP SSE reconnect requests. Retry in {retryAfterSeconds}s."
                            },
                            context.RequestAborted).ConfigureAwait(false);
                        return;
                    }
                }

                context.Response.OnStarting(static state =>
                {
                    var httpContext = (HttpContext)state;
                    if (IsEventStreamResponse(httpContext.Response))
                    {
                        httpContext.Response.Headers["X-Accel-Buffering"] = "no";
                        httpContext.Response.Headers.CacheControl = "no-cache, no-transform";
                        httpContext.Features.Get<IHttpResponseBodyFeature>()?.DisableBuffering();
                    }

                    return Task.CompletedTask;
                }, context);

                originalBodyFeature = context.Features.Get<IHttpResponseBodyFeature>();
                if (originalBodyFeature is not null)
                {
                    // SDK 1.4.2 flushes 200 text/event-stream headers on GET /mcp without initial body bytes,
                    // which stalls reverse proxies (e.g., Cloudflare Tunnel). Emit an initial SSE comment
                    // plus periodic 20s heartbeats strictly while a 200 text/event-stream response is open.
                    var appStopping = context.RequestServices.GetService<IHostApplicationLifetime>()?.ApplicationStopping
                        ?? CancellationToken.None;
                    keepaliveFeature = new SseKeepaliveResponseBodyFeature(originalBodyFeature, context, appStopping);
                    context.Features.Set<IHttpResponseBodyFeature>(keepaliveFeature);
                }
            }

            try
            {
                await next(context).ConfigureAwait(false);
            }
            finally
            {
                if (originalBodyFeature is not null && keepaliveFeature is not null)
                {
                    context.Features.Set<IHttpResponseBodyFeature>(originalBodyFeature);
                }

                if (keepaliveFeature is not null)
                {
                    await keepaliveFeature.DisposeAsync().ConfigureAwait(false);
                }
            }

            if (HttpMethods.IsDelete(context.Request.Method))
            {
                if (!string.IsNullOrWhiteSpace(requestSessionId) &&
                    context.Response.StatusCode is >= 200 and < 300)
                {
                    sessionRegistry.Unregister(requestSessionId);
                    context.RequestServices.GetService<BoundedSseEventStreamStore>()?.RemoveSession(requestSessionId);
                }
            }
            else if (context.Response.Headers.TryGetValue(ServerConstants.McpSessionIdHeaderName, out var respSessionValues))
            {
                var respSessionId = respSessionValues.FirstOrDefault();
                if (!string.IsNullOrWhiteSpace(respSessionId))
                {
                    sessionRegistry.BindSessionProfile(respSessionId, profileSlug);
                }
            }
        });
    }

    public static IEndpointRouteBuilder MapPublicMcpEndpoints(this IEndpointRouteBuilder endpoints)
    {
        // Single optional-route MapMcp avoids duplicate route ambiguity and keeps legacy SSE disabled.
        endpoints.MapMcp("/mcp/{profile?}");
        return endpoints;
    }

    public static async ValueTask<ListToolsResult> HandleListToolsAsync(
        RequestContext<ListToolsRequestParams> request,
        CancellationToken ct)
    {
        var services = request.Services ?? throw new InvalidOperationException("Request services unavailable.");
        var httpContext = services.GetRequiredService<IHttpContextAccessor>().HttpContext;
        var profileSlug = ResolveProfileSlug(httpContext);
        var sessionRegistry = services.GetRequiredService<McpSessionRegistry>();
        var aggregator = services.GetRequiredService<IToolCatalogAggregator>();

        var sessionId = request.Server.SessionId ??
                        httpContext?.Request.Headers[ServerConstants.McpSessionIdHeaderName].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(sessionId) &&
            !sessionRegistry.RegisterOrValidate(sessionId, profileSlug, request.Server))
        {
            throw new McpProtocolException("Session is bound to a different profile.", McpErrorCode.InvalidRequest);
        }

        var catalogResult = await aggregator.GetProfileCatalogAsync(profileSlug, ct).ConfigureAwait(false);
        if (catalogResult.IsFailure)
        {
            return new ListToolsResult { Tools = [] };
        }

        return new ListToolsResult { Tools = [.. catalogResult.Value!.Tools] };
    }

    public static async ValueTask<CallToolResult> HandleCallToolAsync(
        RequestContext<CallToolRequestParams> request,
        CancellationToken ct)
    {
        var services = request.Services ?? throw new InvalidOperationException("Request services unavailable.");
        var httpContext = services.GetRequiredService<IHttpContextAccessor>().HttpContext;
        var profileSlug = ResolveProfileSlug(httpContext);
        var authContext = httpContext?.Items.TryGetValue(ServerConstants.AuthContextItemKey, out var rawAuth) == true
            ? rawAuth as McpRequestAuthContext
            : null;

        var sessionRegistry = services.GetRequiredService<McpSessionRegistry>();
        var aggregator = services.GetRequiredService<IToolCatalogAggregator>();
        var auditLogWriter = services.GetRequiredService<IAuditLogWriter>();

        var sessionId = request.Server.SessionId ??
                        httpContext?.Request.Headers[ServerConstants.McpSessionIdHeaderName].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(sessionId) &&
            !sessionRegistry.RegisterOrValidate(sessionId, profileSlug, request.Server))
        {
            return McpErrorResultBuilder.Create(
                MuaraConstants.ErrorCodes.ProfileScopeMismatch,
                upstream: null,
                profile: profileSlug,
                message: "Session is bound to a different profile.",
                retryable: false);
        }

        var toolName = request.Params?.Name ?? string.Empty;
        var args = request.Params?.Arguments is null
            ? null
            : (IReadOnlyDictionary<string, JsonElement>)request.Params.Arguments;

        var payloadBuffer = services.GetService<LiveAuditPayloadBuffer>();
        return await McpToolAuditHelper.InvokeAndAuditAsync(
            aggregator,
            auditLogWriter,
            payloadBuffer,
            authContext?.RequestId ?? httpContext?.TraceIdentifier ?? Guid.NewGuid().ToString("N"),
            authContext?.ActorType ?? ServerConstants.ActorTypes.Anonymous,
            profileSlug,
            toolName,
            args,
            ct,
            clientId: authContext?.ClientId,
            actorName: authContext?.ActorName).ConfigureAwait(false);
    }

    private static string ResolveProfileSlug(HttpContext? httpContext)
    {
        if (httpContext?.Items.TryGetValue(ServerConstants.ProfileSlugItemKey, out var value) == true &&
            value is string slug &&
            !string.IsNullOrWhiteSpace(slug))
        {
            return slug;
        }

        return MuaraConstants.DefaultProfileSlug;
    }

    private static bool TryExtractMcpProfile(string path, out string profileSlug)
    {
        profileSlug = MuaraConstants.DefaultProfileSlug;
        if (string.Equals(path, "/mcp", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        const string prefix = "/mcp/";
        if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            var segment = path[prefix.Length..];
            if (!string.IsNullOrEmpty(segment) && !segment.Contains('/', StringComparison.Ordinal))
            {
                profileSlug = segment;
                return true;
            }
        }

        return false;
    }

    private static readonly ReadOnlyMemory<byte> SseKeepaliveFrame = ": ok\n\n"u8.ToArray();
    private static readonly ReadOnlyMemory<byte> SseHeartbeatFrame = ": keepalive\n\n"u8.ToArray();

    private static bool IsEventStreamResponse(HttpResponse response) =>
        response.StatusCode == StatusCodes.Status200OK &&
        response.ContentType?.StartsWith("text/event-stream", StringComparison.OrdinalIgnoreCase) == true;

    internal sealed class SseKeepaliveResponseBodyFeature : IHttpResponseBodyFeature, IAsyncDisposable, IDisposable
    {
        private readonly IHttpResponseBodyFeature _inner;
        private readonly HttpContext _httpContext;
        private readonly CancellationToken _applicationStopping;
        private readonly TimeSpan _heartbeatInterval;
        private readonly SemaphoreSlim _writeGate = new(1, 1);
        private readonly CancellationTokenSource _stopCts = new();

        private CancellationTokenSource? _linkedHeartbeatCts;
        private Task? _heartbeatTask;
        private int _keepaliveSent;
        private int _heartbeatStarted;
        private int _hasBodyBytes;
        private int _usedStream;
        private int _writerBorrowed;
        private long _pendingPipeBytes;
        private int _completed;
        private int _disposed;
        private KeepaliveStream? _stream;
        private KeepalivePipeWriter? _writer;

        public SseKeepaliveResponseBodyFeature(
            IHttpResponseBodyFeature inner,
            HttpContext httpContext,
            CancellationToken applicationStopping = default,
            TimeSpan? heartbeatInterval = null)
        {
            _inner = inner;
            _httpContext = httpContext;
            _applicationStopping = applicationStopping;
            _heartbeatInterval = heartbeatInterval ?? TimeSpan.FromSeconds(ServerConstants.PublicMcpSseHeartbeatSeconds);
        }

        public Stream Stream => _stream ??= new KeepaliveStream(this, _inner.Stream);
        public System.IO.Pipelines.PipeWriter Writer => _writer ??= new KeepalivePipeWriter(this, _inner.Writer);

        public void DisableBuffering() => _inner.DisableBuffering();

        public async Task StartAsync(CancellationToken cancellationToken = default)
        {
            await _inner.StartAsync(cancellationToken).ConfigureAwait(false);
            await TryWriteKeepaliveViaWriterAsync(cancellationToken).ConfigureAwait(false);
            EnsureHeartbeatStarted();
        }

        public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default) =>
            _inner.SendFileAsync(path, offset, count, cancellationToken);

        public async Task CompleteAsync()
        {
            Volatile.Write(ref _completed, 1);
            await StopHeartbeatAsync().ConfigureAwait(false);
            await _inner.CompleteAsync().ConfigureAwait(false);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            Volatile.Write(ref _completed, 1);
            try
            {
                _stopCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Already disposed.
            }

            var task = Volatile.Read(ref _heartbeatTask);
            if (task is not null)
            {
                try
                {
                    task.Wait(TimeSpan.FromSeconds(2));
                }
                catch
                {
                    // Best-effort sync drain on cancellation/disconnect.
                }
            }

            _linkedHeartbeatCts?.Dispose();
            _stopCts.Dispose();
            _writeGate.Dispose();
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            Volatile.Write(ref _completed, 1);
            await StopHeartbeatAsync().ConfigureAwait(false);
            _linkedHeartbeatCts?.Dispose();
            _stopCts.Dispose();
            _writeGate.Dispose();
        }

        private async Task StopHeartbeatAsync()
        {
            try
            {
                await _stopCts.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                // Already disposed.
            }

            var task = Volatile.Read(ref _heartbeatTask);
            if (task is not null)
            {
                try
                {
                    await task.ConfigureAwait(false);
                }
                catch
                {
                    // Expected on cancellation or aborted client connection.
                }
            }
        }

        private bool ShouldEmitInitialKeepalive() =>
            Volatile.Read(ref _disposed) == 0 &&
            Volatile.Read(ref _completed) == 0 &&
            Volatile.Read(ref _hasBodyBytes) == 0 &&
            _httpContext.Response.HasStarted &&
            IsEventStreamResponse(_httpContext.Response) &&
            Interlocked.Exchange(ref _keepaliveSent, 1) == 0;

        private void EnsureHeartbeatStarted()
        {
            if (_heartbeatInterval <= TimeSpan.Zero ||
                Volatile.Read(ref _disposed) != 0 ||
                Volatile.Read(ref _completed) != 0 ||
                !_httpContext.Response.HasStarted ||
                !IsEventStreamResponse(_httpContext.Response))
            {
                return;
            }

            if (Interlocked.Exchange(ref _heartbeatStarted, 1) != 0)
            {
                return;
            }

            try
            {
                _linkedHeartbeatCts = CancellationTokenSource.CreateLinkedTokenSource(
                    _httpContext.RequestAborted,
                    _applicationStopping,
                    _stopCts.Token);
                var token = _linkedHeartbeatCts.Token;
                _heartbeatTask = Task.Run(() => RunPeriodicHeartbeatAsync(token), CancellationToken.None);
            }
            catch (ObjectDisposedException)
            {
                // Feature was disposed concurrently right after response start.
            }
        }

        private async Task RunPeriodicHeartbeatAsync(CancellationToken ct)
        {
            using var timer = new PeriodicTimer(_heartbeatInterval);
            try
            {
                while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                {
                    if (Volatile.Read(ref _disposed) != 0 ||
                        Volatile.Read(ref _completed) != 0 ||
                        ct.IsCancellationRequested)
                    {
                        break;
                    }

                    if (!await TryEnterWriteGateAsync(ct).ConfigureAwait(false))
                    {
                        break;
                    }

                    try
                    {
                        if (Volatile.Read(ref _disposed) != 0 ||
                            Volatile.Read(ref _completed) != 0 ||
                            !_httpContext.Response.HasStarted ||
                            !IsEventStreamResponse(_httpContext.Response))
                        {
                            break;
                        }

                        // Never interleave a heartbeat while PipeWriter has a borrowed buffer or unflushed bytes.
                        if (Volatile.Read(ref _writerBorrowed) != 0 ||
                            Interlocked.Read(ref _pendingPipeBytes) > 0 ||
                            (_inner.Writer.CanGetUnflushedBytes && _inner.Writer.UnflushedBytes > 0))
                        {
                            continue;
                        }

                        _inner.DisableBuffering();
                        if (Volatile.Read(ref _usedStream) != 0)
                        {
                            await _inner.Stream.WriteAsync(SseHeartbeatFrame, ct).ConfigureAwait(false);
                            await _inner.Stream.FlushAsync(ct).ConfigureAwait(false);
                        }
                        else
                        {
                            await _inner.Writer.WriteAsync(SseHeartbeatFrame, ct).ConfigureAwait(false);
                            await _inner.Writer.FlushAsync(ct).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        ReleaseWriteGate();
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Clean exit on RequestAborted, ApplicationStopping, or DisposeAsync.
            }
            catch (ObjectDisposedException)
            {
                // Underlying connection/body feature already closed.
            }
            catch (IOException)
            {
                // Client disconnected mid-heartbeat.
            }
        }

        private async ValueTask<bool> TryEnterWriteGateAsync(CancellationToken ct)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return false;
            }

            try
            {
                await _writeGate.WaitAsync(ct).ConfigureAwait(false);
                if (Volatile.Read(ref _disposed) != 0)
                {
                    ReleaseWriteGate();
                    return false;
                }

                return true;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        private bool TryEnterWriteGateSync()
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return false;
            }

            try
            {
                _writeGate.Wait();
                if (Volatile.Read(ref _disposed) != 0)
                {
                    ReleaseWriteGate();
                    return false;
                }

                return true;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        private void ReleaseWriteGate()
        {
            try
            {
                _writeGate.Release();
            }
            catch (ObjectDisposedException)
            {
                // Disposed concurrently while a write/flush was finishing.
            }
        }

        private async Task WriteKeepaliveViaStreamLockedAsync(CancellationToken ct)
        {
            if (!ShouldEmitInitialKeepalive())
            {
                return;
            }

            _inner.DisableBuffering();
            await _inner.Stream.WriteAsync(SseKeepaliveFrame, ct).ConfigureAwait(false);
            await _inner.Stream.FlushAsync(ct).ConfigureAwait(false);
        }

        private async Task WriteKeepaliveViaWriterLockedAsync(CancellationToken ct)
        {
            if (!ShouldEmitInitialKeepalive())
            {
                return;
            }

            _inner.DisableBuffering();
            await _inner.Writer.WriteAsync(SseKeepaliveFrame, ct).ConfigureAwait(false);
            await _inner.Writer.FlushAsync(ct).ConfigureAwait(false);
        }

        private async Task TryWriteKeepaliveViaWriterAsync(CancellationToken ct)
        {
            if (!await TryEnterWriteGateAsync(ct).ConfigureAwait(false))
            {
                return;
            }

            try
            {
                await WriteKeepaliveViaWriterLockedAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                ReleaseWriteGate();
            }
        }

        private sealed class KeepaliveStream(
            SseKeepaliveResponseBodyFeature owner,
            Stream innerStream) : Stream
        {
            public override bool CanRead => innerStream.CanRead;
            public override bool CanSeek => innerStream.CanSeek;
            public override bool CanWrite => innerStream.CanWrite;
            public override long Length => innerStream.Length;
            public override long Position
            {
                get => innerStream.Position;
                set => innerStream.Position = value;
            }

            public override void Flush()
            {
                Volatile.Write(ref owner._usedStream, 1);
                if (!owner.TryEnterWriteGateSync())
                {
                    innerStream.Flush();
                    return;
                }

                try
                {
                    innerStream.Flush();
                }
                finally
                {
                    owner.ReleaseWriteGate();
                }
            }

            public override async Task FlushAsync(CancellationToken cancellationToken)
            {
                Volatile.Write(ref owner._usedStream, 1);
                if (!await owner.TryEnterWriteGateAsync(cancellationToken).ConfigureAwait(false))
                {
                    await innerStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    return;
                }

                try
                {
                    await innerStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    await owner.WriteKeepaliveViaStreamLockedAsync(cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    owner.ReleaseWriteGate();
                }

                owner.EnsureHeartbeatStarted();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                Volatile.Write(ref owner._usedStream, 1);
                if (!owner.TryEnterWriteGateSync())
                {
                    if (count > 0)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    innerStream.Write(buffer, offset, count);
                    return;
                }

                try
                {
                    if (count > 0)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    innerStream.Write(buffer, offset, count);
                }
                finally
                {
                    owner.ReleaseWriteGate();
                }
            }

            public override void Write(ReadOnlySpan<byte> buffer)
            {
                Volatile.Write(ref owner._usedStream, 1);
                if (!owner.TryEnterWriteGateSync())
                {
                    if (!buffer.IsEmpty)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    innerStream.Write(buffer);
                    return;
                }

                try
                {
                    if (!buffer.IsEmpty)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    innerStream.Write(buffer);
                }
                finally
                {
                    owner.ReleaseWriteGate();
                }
            }

            public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                Volatile.Write(ref owner._usedStream, 1);
                if (!await owner.TryEnterWriteGateAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (count > 0)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    await innerStream.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
                    return;
                }

                try
                {
                    if (count > 0)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    await innerStream.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    owner.ReleaseWriteGate();
                }

                owner.EnsureHeartbeatStarted();
            }

            public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                Volatile.Write(ref owner._usedStream, 1);
                if (!await owner.TryEnterWriteGateAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (!buffer.IsEmpty)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    await innerStream.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
                    return;
                }

                try
                {
                    if (!buffer.IsEmpty)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    await innerStream.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    owner.ReleaseWriteGate();
                }

                owner.EnsureHeartbeatStarted();
            }

            public override int Read(byte[] buffer, int offset, int count) => innerStream.Read(buffer, offset, count);
            public override long Seek(long offset, SeekOrigin origin) => innerStream.Seek(offset, origin);
            public override void SetLength(long value) => innerStream.SetLength(value);
        }

        private sealed class KeepalivePipeWriter(
            SseKeepaliveResponseBodyFeature owner,
            System.IO.Pipelines.PipeWriter innerWriter) : System.IO.Pipelines.PipeWriter
        {
            public override bool CanGetUnflushedBytes => true;
            public override long UnflushedBytes =>
                innerWriter.CanGetUnflushedBytes
                    ? Math.Max(innerWriter.UnflushedBytes, Interlocked.Read(ref owner._pendingPipeBytes))
                    : Interlocked.Read(ref owner._pendingPipeBytes);

            public override void Advance(int bytes)
            {
                if (bytes > 0)
                {
                    Volatile.Write(ref owner._hasBodyBytes, 1);
                    Interlocked.Add(ref owner._pendingPipeBytes, bytes);
                }

                innerWriter.Advance(bytes);
            }

            public override Memory<byte> GetMemory(int sizeHint = 0)
            {
                Volatile.Write(ref owner._writerBorrowed, 1);
                return innerWriter.GetMemory(sizeHint);
            }

            public override Span<byte> GetSpan(int sizeHint = 0)
            {
                Volatile.Write(ref owner._writerBorrowed, 1);
                return innerWriter.GetSpan(sizeHint);
            }

            public override void CancelPendingFlush() => innerWriter.CancelPendingFlush();

            public override void Complete(Exception? exception = null)
            {
                Volatile.Write(ref owner._completed, 1);
                Volatile.Write(ref owner._writerBorrowed, 0);
                Interlocked.Exchange(ref owner._pendingPipeBytes, 0);
                innerWriter.Complete(exception);
            }

            public override ValueTask CompleteAsync(Exception? exception = null)
            {
                Volatile.Write(ref owner._completed, 1);
                Volatile.Write(ref owner._writerBorrowed, 0);
                Interlocked.Exchange(ref owner._pendingPipeBytes, 0);
                return innerWriter.CompleteAsync(exception);
            }

            public override async ValueTask<System.IO.Pipelines.FlushResult> FlushAsync(CancellationToken cancellationToken = default)
            {
                if (!await owner.TryEnterWriteGateAsync(cancellationToken).ConfigureAwait(false))
                {
                    var fallback = await innerWriter.FlushAsync(cancellationToken).ConfigureAwait(false);
                    Interlocked.Exchange(ref owner._pendingPipeBytes, 0);
                    Volatile.Write(ref owner._writerBorrowed, 0);
                    return fallback;
                }

                try
                {
                    var result = await innerWriter.FlushAsync(cancellationToken).ConfigureAwait(false);
                    Interlocked.Exchange(ref owner._pendingPipeBytes, 0);
                    Volatile.Write(ref owner._writerBorrowed, 0);
                    await owner.WriteKeepaliveViaWriterLockedAsync(cancellationToken).ConfigureAwait(false);
                    owner.EnsureHeartbeatStarted();
                    return result;
                }
                finally
                {
                    owner.ReleaseWriteGate();
                }
            }

            public override async ValueTask<System.IO.Pipelines.FlushResult> WriteAsync(
                ReadOnlyMemory<byte> source,
                CancellationToken cancellationToken = default)
            {
                if (!await owner.TryEnterWriteGateAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (!source.IsEmpty)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    return await innerWriter.WriteAsync(source, cancellationToken).ConfigureAwait(false);
                }

                try
                {
                    if (!source.IsEmpty)
                    {
                        Volatile.Write(ref owner._hasBodyBytes, 1);
                    }

                    var result = await innerWriter.WriteAsync(source, cancellationToken).ConfigureAwait(false);
                    Interlocked.Exchange(ref owner._pendingPipeBytes, 0);
                    Volatile.Write(ref owner._writerBorrowed, 0);
                    owner.EnsureHeartbeatStarted();
                    return result;
                }
                finally
                {
                    owner.ReleaseWriteGate();
                }
            }
        }
    }

    private static Task WriteUnauthorizedAsync(HttpContext context, string resourceMetadataUrl)
    {
        context.Response.Headers.WWWAuthenticate = $"Bearer resource_metadata=\"{resourceMetadataUrl}\"";
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return context.Response.WriteAsJsonAsync(
            new
            {
                errorCode = ServerConstants.ErrorCodes.Unauthorized,
                message = "Valid Bearer token required."
            },
            context.RequestAborted);
    }
}
