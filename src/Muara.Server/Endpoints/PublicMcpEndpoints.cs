using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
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
                    // which stalls reverse proxies (e.g., Cloudflare Tunnel). Emit a single SSE comment strictly
                    // after StartAsync commits a 200 text/event-stream response, before any events are written.
                    keepaliveFeature = new SseKeepaliveResponseBodyFeature(originalBodyFeature, context);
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

                keepaliveFeature?.Dispose();
            }

            if (HttpMethods.IsDelete(context.Request.Method))
            {
                if (!string.IsNullOrWhiteSpace(requestSessionId) &&
                    context.Response.StatusCode is >= 200 and < 300)
                {
                    sessionRegistry.Unregister(requestSessionId);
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

    private static bool IsEventStreamResponse(HttpResponse response) =>
        response.StatusCode == StatusCodes.Status200OK &&
        response.ContentType?.StartsWith("text/event-stream", StringComparison.OrdinalIgnoreCase) == true;

    internal sealed class SseKeepaliveResponseBodyFeature(
        IHttpResponseBodyFeature inner,
        HttpContext httpContext) : IHttpResponseBodyFeature, IDisposable
    {
        private readonly SemaphoreSlim _writeGate = new(1, 1);
        private int _keepaliveSent;
        private int _hasBodyBytes;
        private int _disposed;
        private KeepaliveStream? _stream;
        private KeepalivePipeWriter? _writer;

        public Stream Stream => _stream ??= new KeepaliveStream(this, inner.Stream);
        public System.IO.Pipelines.PipeWriter Writer => _writer ??= new KeepalivePipeWriter(this, inner.Writer);

        public void DisableBuffering() => inner.DisableBuffering();

        public async Task StartAsync(CancellationToken cancellationToken = default)
        {
            await inner.StartAsync(cancellationToken).ConfigureAwait(false);
            await TryWriteKeepaliveViaWriterAsync(cancellationToken).ConfigureAwait(false);
        }

        public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default) =>
            inner.SendFileAsync(path, offset, count, cancellationToken);

        public Task CompleteAsync() => inner.CompleteAsync();

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _writeGate.Dispose();
            }
        }

        private bool ShouldEmitKeepalive() =>
            Volatile.Read(ref _disposed) == 0 &&
            Volatile.Read(ref _hasBodyBytes) == 0 &&
            httpContext.Response.HasStarted &&
            IsEventStreamResponse(httpContext.Response) &&
            Interlocked.Exchange(ref _keepaliveSent, 1) == 0;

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
            if (!ShouldEmitKeepalive())
            {
                return;
            }

            inner.DisableBuffering();
            await inner.Stream.WriteAsync(SseKeepaliveFrame, ct).ConfigureAwait(false);
            await inner.Stream.FlushAsync(ct).ConfigureAwait(false);
        }

        private async Task WriteKeepaliveViaWriterLockedAsync(CancellationToken ct)
        {
            if (!ShouldEmitKeepalive())
            {
                return;
            }

            inner.DisableBuffering();
            await inner.Writer.WriteAsync(SseKeepaliveFrame, ct).ConfigureAwait(false);
            await inner.Writer.FlushAsync(ct).ConfigureAwait(false);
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

            public override void Flush() => innerStream.Flush();

            public override async Task FlushAsync(CancellationToken cancellationToken)
            {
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
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                if (count > 0)
                {
                    Volatile.Write(ref owner._hasBodyBytes, 1);
                }

                innerStream.Write(buffer, offset, count);
            }

            public override void Write(ReadOnlySpan<byte> buffer)
            {
                if (!buffer.IsEmpty)
                {
                    Volatile.Write(ref owner._hasBodyBytes, 1);
                }

                innerStream.Write(buffer);
            }

            public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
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
            }

            public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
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
            }

            public override int Read(byte[] buffer, int offset, int count) => innerStream.Read(buffer, offset, count);
            public override long Seek(long offset, SeekOrigin origin) => innerStream.Seek(offset, origin);
            public override void SetLength(long value) => innerStream.SetLength(value);
        }

        private sealed class KeepalivePipeWriter(
            SseKeepaliveResponseBodyFeature owner,
            System.IO.Pipelines.PipeWriter innerWriter) : System.IO.Pipelines.PipeWriter
        {
            public override bool CanGetUnflushedBytes => innerWriter.CanGetUnflushedBytes;
            public override long UnflushedBytes => innerWriter.UnflushedBytes;

            public override void Advance(int bytes)
            {
                if (bytes > 0)
                {
                    Volatile.Write(ref owner._hasBodyBytes, 1);
                }

                innerWriter.Advance(bytes);
            }

            public override Memory<byte> GetMemory(int sizeHint = 0) => innerWriter.GetMemory(sizeHint);
            public override Span<byte> GetSpan(int sizeHint = 0) => innerWriter.GetSpan(sizeHint);
            public override void CancelPendingFlush() => innerWriter.CancelPendingFlush();
            public override void Complete(Exception? exception = null) => innerWriter.Complete(exception);
            public override ValueTask CompleteAsync(Exception? exception = null) => innerWriter.CompleteAsync(exception);

            public override async ValueTask<System.IO.Pipelines.FlushResult> FlushAsync(CancellationToken cancellationToken = default)
            {
                if (!await owner.TryEnterWriteGateAsync(cancellationToken).ConfigureAwait(false))
                {
                    return await innerWriter.FlushAsync(cancellationToken).ConfigureAwait(false);
                }

                try
                {
                    var result = await innerWriter.FlushAsync(cancellationToken).ConfigureAwait(false);
                    await owner.WriteKeepaliveViaWriterLockedAsync(cancellationToken).ConfigureAwait(false);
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

                    return await innerWriter.WriteAsync(source, cancellationToken).ConfigureAwait(false);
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
