using System.Diagnostics;
using System.Globalization;
using System.Net.ServerSentEvents;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Features.Profiles;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Server.Features.Audit;
using Muara.Server.Features.Auth;
using Muara.Server.Security;
using Muara.Server.Services;

namespace Muara.Server.Endpoints;

public static class AdminEndpoints
{
    private static readonly DateTimeOffset ProcessStartUtc = DateTimeOffset.UtcNow;
    private static readonly TimeSpan SseHeartbeatInterval = TimeSpan.FromSeconds(20);

    public static IEndpointRouteBuilder MapAdminEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/", HandleAdminRoot);
        endpoints.MapGet("/assets/{*path}", HandleAdminAsset);

        var api = endpoints.MapGroup("/admin/api");

        api.MapPost("/auth/login", HandleLoginAsync);
        api.MapPost("/auth/logout", HandleLogoutAsync);
        api.MapGet("/auth/session", HandleGetSessionAsync);

        api.MapGet("/overview", HandleGetOverviewAsync);
        api.MapGet("/capabilities", HandleGetCapabilities);

        api.MapGet("/upstreams", HandleGetUpstreamsAsync);
        api.MapGet("/upstreams/{idOrSlug}/tools", HandleGetUpstreamToolsAsync);
        api.MapPost("/upstreams", HandleCreateUpstreamAsync);
        api.MapPut("/upstreams/{slug}", HandleUpdateUpstreamAsync);
        api.MapPatch("/upstreams/{slug}/toggle", HandleToggleUpstreamAsync);
        api.MapPost("/upstreams/{slug}/refresh", HandleRefreshUpstreamAsync);
        api.MapPost("/upstreams/refresh", HandleRefreshAllUpstreamsAsync);
        api.MapDelete("/upstreams/{slug}", HandleDeleteUpstreamAsync);

        api.MapGet("/profiles", HandleGetProfilesAsync);
        api.MapPost("/profiles", HandleCreateProfileAsync);
        api.MapPut("/profiles/{slug}", HandleUpdateProfileAsync);
        api.MapDelete("/profiles/{slug}", HandleDeleteProfileAsync);

        api.MapGet("/pats", HandleListPatsAsync);
        api.MapPost("/pats", HandleCreatePatAsync);
        api.MapPost("/pats/{id}/revoke", HandleRevokePatAsync);

        api.MapGet("/oauth-clients", HandleListOAuthClientsAsync);
        api.MapPost("/oauth-clients", HandleCreateOAuthClientAsync);
        api.MapPost("/oauth-clients/{clientId}/rotate-secret", HandleRotateOAuthClientSecretAsync);
        api.MapPost("/oauth-clients/{clientId}/revoke", HandleRevokeOAuthClientAsync);

        api.MapGet("/audit", HandleGetAuditLogsAsync);
        api.MapGet("/events", HandleSseEvents);

        return endpoints;
    }

    private static IResult HandleAdminRoot(HttpContext context)
    {
        var nonce = TokenCrypto.GenerateBase64Url(16);
        var headers = context.Response.Headers;
        headers.CacheControl = "no-store";
        headers.Pragma = "no-cache";
        headers.XContentTypeOptions = "nosniff";
        headers.XFrameOptions = "DENY";
        headers["Referrer-Policy"] = "same-origin";
        headers["Content-Security-Policy"] =
            $"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

        return Results.Content(AdminUiAssets.RenderIndexHtml(nonce), "text/html; charset=utf-8");
    }

    private static IResult HandleAdminAsset(string? path, HttpContext context)
    {
        if (!AdminUiAssets.TryGetAsset(path, out var bytes, out var contentType))
        {
            return Results.NotFound();
        }

        var headers = context.Response.Headers;
        headers.XContentTypeOptions = "nosniff";
        headers.CacheControl = "private, max-age=300";

        return Results.Bytes(bytes, contentType);
    }

    private static async Task<IResult> HandleLoginAsync(
        LoginRequest? body,
        HttpContext context,
        IMediator mediator,
        AuthRateLimiter rateLimiter,
        IAuditLogWriter auditLogWriter,
        IOptions<MuaraOptions> options,
        CancellationToken ct)
    {
        var ipKey = ClientIpResolver.ResolveClientIpKey(context, options.Value.Host);
        if (!rateLimiter.TryReserveAttempt(ipKey, out var retryAfter))
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
            return ErrorResult(StatusCodes.Status429TooManyRequests, ServerConstants.ErrorCodes.RateLimited, "Too many failed attempts.");
        }

        var result = await mediator.SendAsync(new AdminLoginCommand(body?.Passphrase ?? string.Empty), ct).ConfigureAwait(false);
        if (result.IsFailure)
        {
            await auditLogWriter.WriteAsync(new AuditLogEntry(
                context.TraceIdentifier,
                ServerConstants.ActorTypes.Admin,
                ProfileSlug: null,
                UpstreamSlug: null,
                ToolName: null,
                ServerConstants.Decisions.Deny,
                ServerConstants.ErrorCodes.Unauthorized,
                0,
                "Admin login rejected."), ct).ConfigureAwait(false);

            if (rateLimiter.IsRateLimited(ipKey, out var retryNow))
            {
                context.Response.Headers.RetryAfter = retryNow.ToString(CultureInfo.InvariantCulture);
                return ErrorResult(StatusCodes.Status429TooManyRequests, ServerConstants.ErrorCodes.RateLimited, "Too many failed attempts.");
            }

            return MapError(result.Error!);
        }

        rateLimiter.Reset(ipKey);
        var login = result.Value!;
        context.Response.Cookies.Append(
            ServerConstants.AdminSessionCookieName,
            login.SessionToken,
            BuildAdminCookieOptions(context, login.Session.ExpiresUtc));

        await auditLogWriter.WriteAsync(new AuditLogEntry(
            context.TraceIdentifier,
            ServerConstants.ActorTypes.Admin,
            ProfileSlug: null,
            UpstreamSlug: null,
            ToolName: null,
            ServerConstants.Decisions.Allow,
            ErrorCode: null,
            0,
            "Admin session created."), ct).ConfigureAwait(false);

        return Results.Ok(login.Session);
    }

    private static async Task<IResult> HandleLogoutAsync(
        HttpContext context,
        IMediator mediator,
        CancellationToken ct)
    {
        var session = GetAdminSession(context);
        if (session is not null)
        {
            await mediator.SendAsync(new AdminLogoutCommand(session.SessionHash), ct).ConfigureAwait(false);
        }

        context.Response.Cookies.Delete(
            ServerConstants.AdminSessionCookieName,
            BuildAdminCookieOptions(context, expiresUtc: null));

        return Results.NoContent();
    }

    private static async Task<IResult> HandleGetSessionAsync(
        HttpContext context,
        IMediator mediator,
        CancellationToken ct)
    {
        var session = GetAdminSession(context);
        if (session is null)
        {
            return ErrorResult(StatusCodes.Status401Unauthorized, ServerConstants.ErrorCodes.Unauthorized, "Authentication required.");
        }

        var result = await mediator.SendAsync(new GetCurrentAdminSessionQuery(session.SessionHash), ct).ConfigureAwait(false);
        return result.IsSuccess ? Results.Ok(result.Value) : MapError(result.Error!);
    }

    private static async Task<IResult> HandleGetOverviewAsync(
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        IUpstreamCircuitBreaker circuitBreaker,
        IToolCatalogAggregator catalogAggregator,
        McpSessionRegistry sessionRegistry,
        IOptions<MuaraOptions> options,
        BoundPortsState boundPorts,
        CancellationToken ct)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var upstreams = await db.Upstreams
            .AsNoTracking()
            .Select(u => new { u.Slug, u.Enabled, u.HealthState })
            .ToListAsync(ct)
            .ConfigureAwait(false);

        int online = 0, degraded = 0, offline = 0, paused = 0, totalTools = 0;
        foreach (var upstream in upstreams)
        {
            if (!upstream.Enabled)
            {
                paused++;
                continue;
            }

            totalTools += catalogAggregator.GetDiscoveredToolCount(upstream.Slug);
            var snap = circuitBreaker.GetSnapshot(upstream.Slug);
            var state = !string.Equals(snap.HealthState, MuaraConstants.HealthStates.Unknown, StringComparison.Ordinal)
                ? snap.HealthState
                : upstream.HealthState;

            switch (state)
            {
                case MuaraConstants.HealthStates.Online:
                    online++;
                    break;
                case MuaraConstants.HealthStates.Degraded:
                    degraded++;
                    break;
                case MuaraConstants.HealthStates.Offline:
                    offline++;
                    break;
            }
        }

        var now = DateTimeOffset.UtcNow;
        var profilesCount = await db.Profiles.AsNoTracking().CountAsync(ct).ConfigureAwait(false);
        var patRows = await db.Pats
            .AsNoTracking()
            .Where(p => p.RevokedUtc == null)
            .Select(p => p.ExpiresUtc)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        var activePatsCount = patRows.Count(exp =>
            exp is null ||
            (DateTimeOffset.TryParse(exp, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto) && dto > now));

        var oauthClientRows = await db.OAuthClients
            .AsNoTracking()
            .Where(c => c.RevokedUtc == null)
            .Select(c => new { c.IsDynamic, c.ExpiresUtc })
            .ToListAsync(ct)
            .ConfigureAwait(false);
        var activeOAuthClientsCount = oauthClientRows.Count(c =>
            !c.IsDynamic || !OAuthEndpoints.IsExpiredUtc(c.ExpiresUtc, now));

        var opts = options.Value;
        var uptimeSeconds = (long)Math.Max(0, (now - ProcessStartUtc).TotalSeconds);

        return Results.Ok(new
        {
            version = MuaraVersion.Current,
            uptimeSeconds,
            publicPort = boundPorts.PublicPort > 0 ? boundPorts.PublicPort : opts.Host.PublicPort,
            adminPort = boundPorts.AdminPort > 0 ? boundPorts.AdminPort : opts.Host.AdminPort,
            publicBaseUrl = OAuthEndpoints.ResolvePublicBaseUrl(opts, boundPorts),
            upstreamsTotal = upstreams.Count,
            upstreamsOnline = online,
            upstreamsDegraded = degraded,
            upstreamsOffline = offline,
            upstreamsPaused = paused,
            profilesCount,
            activePatsCount,
            activeOAuthClientsCount,
            totalTools,
            activeSessionsCount = sessionRegistry.ActiveSessionCount,
            allowPrivateNetworkUpstreams = opts.Security.AllowPrivateNetworkUpstreams
        });
    }

    private static IResult HandleGetCapabilities(
        IOptions<MuaraOptions> options,
        BoundPortsState boundPorts)
    {
        var opts = options.Value;
        var enableDcr = opts.Auth.EnableDynamicClientRegistration;
        var publicBaseUrl = OAuthEndpoints.ResolvePublicBaseUrl(opts, boundPorts);

        return Results.Ok(new
        {
            version = MuaraVersion.Current,
            allowStdioUpstreams = opts.Security.AllowStdioUpstreams,
            allowedStdioCommands = opts.Security.AllowedStdioCommands,
            enableDynamicClientRegistration = enableDcr,
            maxDynamicOAuthClients = opts.Auth.MaxDynamicOAuthClients,
            dynamicClientTtlDays = opts.Auth.DynamicClientTtlDays,
            dcrRateLimitPerMinute = opts.Auth.DcrRateLimitPerMinute,
            registrationEndpoint = enableDcr ? $"{publicBaseUrl}/oauth/register" : null
        });
    }

    private static async Task<IResult> HandleGetUpstreamsAsync(IMediator mediator, CancellationToken ct)
    {
        var result = await mediator.SendAsync(new GetUpstreamsQuery(), ct).ConfigureAwait(false);
        return result.IsSuccess ? Results.Ok(result.Value) : MapError(result.Error!);
    }

    private static async Task<IResult> HandleGetUpstreamToolsAsync(
        string idOrSlug,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        IUpstreamCircuitBreaker circuitBreaker,
        IToolCatalogAggregator catalogAggregator,
        IOutputRedactor outputRedactor,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(idOrSlug))
        {
            return ErrorResult(
                StatusCodes.Status404NotFound,
                MuaraConstants.ErrorCodes.NotFound,
                "Upstream was not found.");
        }

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var upstream = await db.Upstreams
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == idOrSlug || u.Slug == idOrSlug, ct)
            .ConfigureAwait(false);

        if (upstream is null)
        {
            return ErrorResult(
                StatusCodes.Status404NotFound,
                MuaraConstants.ErrorCodes.NotFound,
                "Upstream was not found.");
        }

        var snap = circuitBreaker.GetSnapshot(upstream.Slug);
        var healthState = !upstream.Enabled
            ? MuaraConstants.HealthStates.Paused
            : !string.Equals(snap.HealthState, MuaraConstants.HealthStates.Unknown, StringComparison.Ordinal)
                ? snap.HealthState
                : upstream.HealthState;

        DateTimeOffset? lastCheckedUtc = snap.LastCheckedUtc;
        if (lastCheckedUtc is null &&
            DateTimeOffset.TryParse(upstream.LastCheckedUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedChecked))
        {
            lastCheckedUtc = parsedChecked;
        }

        var snapshotTools = !upstream.Enabled ||
                            string.Equals(healthState, MuaraConstants.HealthStates.Offline, StringComparison.Ordinal)
            ? []
            : catalogAggregator.GetUpstreamToolsSnapshot(upstream.Slug);

        var items = new List<UpstreamToolInspectorItem>(snapshotTools.Count);
        foreach (var tool in snapshotTools)
        {
            var (schemaJson, truncated) = SerializeBoundedInputSchema(
                tool.InputSchema,
                ServerConstants.MaxToolSchemaBytes,
                outputRedactor);
            items.Add(new UpstreamToolInspectorItem(
                Name: tool.Name,
                Description: tool.Description is null ? null : outputRedactor.Redact(tool.Description),
                InputSchemaJson: schemaJson,
                InputSchemaTruncated: truncated,
                ReadOnlyHint: tool.Annotations?.ReadOnlyHint));
        }

        return Results.Ok(new UpstreamToolInspectorResponse(
            UpstreamId: upstream.Id,
            Slug: upstream.Slug,
            HealthState: healthState,
            LastCheckedUtc: lastCheckedUtc,
            Tools: items));
    }

    private static (string Json, bool Truncated) SerializeBoundedInputSchema(
        JsonElement schema,
        int maxBytes,
        IOutputRedactor redactor)
    {
        if (schema.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
        {
            return ("{}", false);
        }

        using var buffer = new BoundedUtf8Stream(maxBytes);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            WriteRedactedJsonElement(writer, schema, redactor, buffer);
            if (!buffer.Exceeded)
            {
                writer.Flush();
            }
        }

        return buffer.Exceeded
            ? ("{}", true)
            : (buffer.GetUtf8String(), false);
    }

    private static void WriteRedactedJsonElement(
        Utf8JsonWriter writer,
        JsonElement element,
        IOutputRedactor redactor,
        BoundedUtf8Stream stream)
    {
        if (stream.Exceeded || writer.BytesCommitted + writer.BytesPending > stream.MaxBytes)
        {
            stream.MarkExceeded();
            return;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject())
                {
                    if (stream.Exceeded || writer.BytesCommitted + writer.BytesPending > stream.MaxBytes)
                    {
                        stream.MarkExceeded();
                        return;
                    }

                    writer.WritePropertyName(redactor.Redact(prop.Name));
                    WriteRedactedJsonElement(writer, prop.Value, redactor, stream);
                }

                if (!stream.Exceeded)
                {
                    writer.WriteEndObject();
                }
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    if (stream.Exceeded || writer.BytesCommitted + writer.BytesPending > stream.MaxBytes)
                    {
                        stream.MarkExceeded();
                        return;
                    }

                    WriteRedactedJsonElement(writer, item, redactor, stream);
                }

                if (!stream.Exceeded)
                {
                    writer.WriteEndArray();
                }
                break;

            case JsonValueKind.String:
                writer.WriteStringValue(redactor.Redact(element.GetString() ?? string.Empty));
                break;

            default:
                element.WriteTo(writer);
                break;
        }
    }

    private sealed class BoundedUtf8Stream(int maxBytes) : Stream
    {
        private readonly MemoryStream _buffer = new(Math.Min(maxBytes, 4096));

        public int MaxBytes => maxBytes;
        public bool Exceeded { get; private set; }
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _buffer.Length;
        public override long Position
        {
            get => _buffer.Position;
            set => throw new NotSupportedException();
        }

        public void MarkExceeded()
        {
            if (!Exceeded)
            {
                Exceeded = true;
                _buffer.SetLength(0);
            }
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (Exceeded)
            {
                return;
            }

            if (_buffer.Length + buffer.Length > maxBytes)
            {
                MarkExceeded();
                return;
            }

            _buffer.Write(buffer);
        }

        public string GetUtf8String() => Encoding.UTF8.GetString(_buffer.GetBuffer(), 0, (int)_buffer.Length);

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _buffer.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private static async Task<IResult> HandleCreateUpstreamAsync(
        UpsertUpstreamRequest body,
        IMediator mediator,
        AdminEventBroadcaster eventBroadcaster,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(ToCommand(body.Slug ?? string.Empty, body), ct).ConfigureAwait(false);
        if (result.IsFailure)
        {
            return MapError(result.Error!);
        }

        eventBroadcaster.Publish("upstream_health", new { slug = result.Value!.Slug, healthState = result.Value.HealthState });
        return Results.Ok(result.Value);
    }

    private static async Task<IResult> HandleUpdateUpstreamAsync(
        string slug,
        UpsertUpstreamRequest body,
        IMediator mediator,
        AdminEventBroadcaster eventBroadcaster,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(ToCommand(slug, body), ct).ConfigureAwait(false);
        if (result.IsFailure)
        {
            return MapError(result.Error!);
        }

        eventBroadcaster.Publish("upstream_health", new { slug = result.Value!.Slug, healthState = result.Value.HealthState });
        return Results.Ok(result.Value);
    }

    private static UpsertUpstreamCommand ToCommand(string slug, UpsertUpstreamRequest body) => new(
        Slug: slug,
        DisplayName: body.DisplayName,
        Url: body.Url ?? string.Empty,
        Enabled: body.Enabled,
        AuthType: body.AuthType,
        AuthHeaderName: body.AuthHeaderName,
        SecretPlaintext: body.SecretPlaintext,
        ClearSecret: body.ClearSecret,
        ToolPrefixMode: body.ToolPrefixMode,
        DiscoveryTimeoutSec: body.DiscoveryTimeoutSec,
        CallTimeoutSec: body.CallTimeoutSec,
        AttachToDefaultProfileOnCreate: body.AttachToDefaultProfileOnCreate,
        TransportType: body.TransportType,
        StdioCommand: body.StdioCommand,
        StdioArgs: body.StdioArgs,
        StdioWorkingDir: body.StdioWorkingDir,
        StdioEnv: body.StdioEnv,
        StdioSecretEnv: body.StdioSecretEnv,
        ClearEnvSecrets: body.ClearEnvSecrets);

    private static async Task<IResult> HandleToggleUpstreamAsync(
        string slug,
        ToggleUpstreamRequest body,
        IMediator mediator,
        AdminEventBroadcaster eventBroadcaster,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(new ToggleUpstreamCommand(slug, body.Enabled), ct).ConfigureAwait(false);
        if (result.IsFailure)
        {
            return MapError(result.Error!);
        }

        eventBroadcaster.Publish("upstream_health", new { slug = result.Value!.Slug, healthState = result.Value.HealthState });
        return Results.Ok(result.Value);
    }

    private static async Task<IResult> HandleRefreshUpstreamAsync(
        string slug,
        IToolCatalogAggregator catalogAggregator,
        IOutputRedactor outputRedactor,
        AdminEventBroadcaster eventBroadcaster,
        CancellationToken ct)
    {
        var discovery = await catalogAggregator.RefreshUpstreamAsync(slug, ct).ConfigureAwait(false);
        if (string.Equals(discovery.ErrorCode, MuaraConstants.ErrorCodes.NotFound, StringComparison.Ordinal))
        {
            return ErrorResult(StatusCodes.Status404NotFound, MuaraConstants.ErrorCodes.NotFound, $"Upstream '{slug}' was not found.");
        }

        eventBroadcaster.Publish("upstream_health", new { slug, reachable = discovery.Reachable });

        return Results.Ok(new
        {
            slug,
            reachable = discovery.Reachable,
            serverName = discovery.ServerName,
            serverVersion = discovery.ServerVersion,
            latencyMs = discovery.LatencyMs,
            discoveredToolCount = discovery.Tools.Count,
            errorCode = discovery.ErrorCode,
            message = discovery.Message is null ? null : outputRedactor.Redact(discovery.Message)
        });
    }

    private static async Task<IResult> HandleRefreshAllUpstreamsAsync(
        IToolCatalogAggregator catalogAggregator,
        AdminEventBroadcaster eventBroadcaster,
        CancellationToken ct)
    {
        await catalogAggregator.RefreshAllAsync(ct).ConfigureAwait(false);
        eventBroadcaster.Publish("upstream_health", new { checkedUtc = DateTimeOffset.UtcNow });
        return Results.Ok(new { refreshed = true });
    }

    private static async Task<IResult> HandleDeleteUpstreamAsync(
        string slug,
        IMediator mediator,
        AdminEventBroadcaster eventBroadcaster,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(new DeleteUpstreamCommand(slug), ct).ConfigureAwait(false);
        if (result.IsFailure)
        {
            return MapError(result.Error!);
        }

        eventBroadcaster.Publish("upstream_health", new { slug, deleted = true });
        return Results.NoContent();
    }

    private static async Task<IResult> HandleGetProfilesAsync(IMediator mediator, CancellationToken ct)
    {
        var result = await mediator.SendAsync(new GetProfilesQuery(), ct).ConfigureAwait(false);
        return result.IsSuccess ? Results.Ok(result.Value) : MapError(result.Error!);
    }

    private static Task<IResult> HandleCreateProfileAsync(
        UpsertProfileCommand body,
        IMediator mediator,
        AdminEventBroadcaster eventBroadcaster,
        McpSessionRegistry sessionRegistry,
        IHostApplicationLifetime lifetime,
        ILoggerFactory loggerFactory,
        CancellationToken ct) =>
        UpsertProfileCoreAsync(body, mediator, eventBroadcaster, sessionRegistry, lifetime, loggerFactory, ct);

    private static Task<IResult> HandleUpdateProfileAsync(
        string slug,
        UpsertProfileCommand body,
        IMediator mediator,
        AdminEventBroadcaster eventBroadcaster,
        McpSessionRegistry sessionRegistry,
        IHostApplicationLifetime lifetime,
        ILoggerFactory loggerFactory,
        CancellationToken ct) =>
        UpsertProfileCoreAsync(body with { Slug = slug }, mediator, eventBroadcaster, sessionRegistry, lifetime, loggerFactory, ct);

    private static async Task<IResult> UpsertProfileCoreAsync(
        UpsertProfileCommand command,
        IMediator mediator,
        AdminEventBroadcaster eventBroadcaster,
        McpSessionRegistry sessionRegistry,
        IHostApplicationLifetime lifetime,
        ILoggerFactory loggerFactory,
        CancellationToken ct)
    {
        if (ServerConstants.IsReservedProfileSlug(command.Slug))
        {
            return ErrorResult(
                StatusCodes.Status400BadRequest,
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Profile slug '{command.Slug}' is reserved.");
        }

        var result = await mediator.SendAsync(command, ct).ConfigureAwait(false);
        if (result.IsFailure)
        {
            return MapError(result.Error!);
        }

        eventBroadcaster.Publish("profile_updated", new { slug = result.Value!.Slug, action = "upsert" });
        NotifyProfilesChangedSafe(sessionRegistry, result.Value.Slug, lifetime, loggerFactory);
        return Results.Ok(result.Value);
    }

    private static async Task<IResult> HandleDeleteProfileAsync(
        string slug,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        AdminEventBroadcaster eventBroadcaster,
        McpSessionRegistry sessionRegistry,
        IHostApplicationLifetime lifetime,
        ILoggerFactory loggerFactory,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(slug))
        {
            return ErrorResult(
                StatusCodes.Status400BadRequest,
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Profile slug is required.");
        }

        if (string.Equals(slug, MuaraConstants.DefaultProfileSlug, StringComparison.Ordinal))
        {
            return ErrorResult(
                StatusCodes.Status400BadRequest,
                MuaraConstants.ErrorCodes.ValidationFailed,
                "The default profile cannot be deleted.");
        }

        var nowIso = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);

        var deleted = await db.Profiles
            .Where(p => p.Slug == slug && !p.IsDefault)
            .ExecuteDeleteAsync(ct)
            .ConfigureAwait(false);

        if (deleted == 0)
        {
            return ErrorResult(
                StatusCodes.Status404NotFound,
                MuaraConstants.ErrorCodes.NotFound,
                $"Profile '{slug}' was not found or cannot be deleted.");
        }

        // Revoke active OAuth tokens and unconsumed auth codes bound to the deleted profile in the same transaction.
        await db.OAuthTokens
            .Where(t => t.ProfileSlug == slug && t.RevokedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(t => t.RevokedUtc, nowIso),
                ct)
            .ConfigureAwait(false);

        await db.OAuthAuthCodes
            .Where(c => c.ProfileSlug == slug && c.ConsumedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(c => c.ConsumedUtc, nowIso),
                ct)
            .ConfigureAwait(false);

        await tx.CommitAsync(ct).ConfigureAwait(false);

        eventBroadcaster.Publish("profile_updated", new { slug, action = "delete" });
        NotifyProfilesChangedSafe(sessionRegistry, slug, lifetime, loggerFactory);
        return Results.NoContent();
    }

    private static void NotifyProfilesChangedSafe(
        McpSessionRegistry sessionRegistry,
        string slug,
        IHostApplicationLifetime lifetime,
        ILoggerFactory loggerFactory)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                await sessionRegistry
                    .NotifyProfilesChangedAsync([slug], lifetime.ApplicationStopping)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (lifetime.ApplicationStopping.IsCancellationRequested)
            {
                // Host shutting down.
            }
            catch (Exception ex)
            {
                loggerFactory
                    .CreateLogger("Muara.AdminEndpoints")
                    .LogDebug("Profile change notification skipped ({ExceptionType}).", ex.GetType().Name);
            }
        });
    }

    private static async Task<IResult> HandleListPatsAsync(IMediator mediator, CancellationToken ct)
    {
        var result = await mediator.SendAsync(new ListPatsQuery(), ct).ConfigureAwait(false);
        return result.IsSuccess ? Results.Ok(result.Value) : MapError(result.Error!);
    }

    private static async Task<IResult> HandleCreatePatAsync(
        CreatePatCommand body,
        IMediator mediator,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(body, ct).ConfigureAwait(false);
        return result.IsSuccess
            ? Results.Json(result.Value, statusCode: StatusCodes.Status201Created)
            : MapError(result.Error!);
    }

    private static async Task<IResult> HandleRevokePatAsync(
        string id,
        IMediator mediator,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(new RevokePatCommand(id), ct).ConfigureAwait(false);
        return result.IsSuccess ? Results.NoContent() : MapError(result.Error!);
    }

    private static async Task<IResult> HandleListOAuthClientsAsync(IMediator mediator, CancellationToken ct)
    {
        var result = await mediator.SendAsync(new ListOAuthClientsQuery(), ct).ConfigureAwait(false);
        return result.IsSuccess ? Results.Ok(result.Value) : MapError(result.Error!);
    }

    private static async Task<IResult> HandleCreateOAuthClientAsync(
        CreateOAuthClientCommand body,
        IMediator mediator,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(body, ct).ConfigureAwait(false);
        return result.IsSuccess
            ? Results.Json(result.Value, statusCode: StatusCodes.Status201Created)
            : MapError(result.Error!);
    }

    private static async Task<IResult> HandleRotateOAuthClientSecretAsync(
        string clientId,
        IMediator mediator,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(new RotateOAuthClientSecretCommand(clientId), ct).ConfigureAwait(false);
        return result.IsSuccess ? Results.Ok(result.Value) : MapError(result.Error!);
    }

    private static async Task<IResult> HandleRevokeOAuthClientAsync(
        string clientId,
        IMediator mediator,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(new RevokeOAuthClientCommand(clientId), ct).ConfigureAwait(false);
        return result.IsSuccess ? Results.NoContent() : MapError(result.Error!);
    }

    private static async Task<IResult> HandleGetAuditLogsAsync(
        int? limit,
        DateTimeOffset? beforeUtc,
        string? upstreamSlug,
        string? profileSlug,
        string? decision,
        IMediator mediator,
        CancellationToken ct)
    {
        var result = await mediator.SendAsync(
            new GetAuditLogsQuery(
                Limit: limit ?? 50,
                BeforeUtc: beforeUtc,
                UpstreamSlug: upstreamSlug,
                ProfileSlug: profileSlug,
                Decision: decision),
            ct).ConfigureAwait(false);

        return result.IsSuccess ? Results.Ok(result.Value) : MapError(result.Error!);
    }

    private static IResult HandleSseEvents(
        HttpContext context,
        AdminEventBroadcaster eventBroadcaster)
    {
        var session = GetAdminSession(context);
        if (session is null)
        {
            return ErrorResult(StatusCodes.Status401Unauthorized, ServerConstants.ErrorCodes.Unauthorized, "Authentication required.");
        }

        if (!eventBroadcaster.TrySubscribe(session.SessionHash, out var subscription) || subscription is null)
        {
            return ErrorResult(
                StatusCodes.Status429TooManyRequests,
                ServerConstants.ErrorCodes.RateLimited,
                "Maximum SSE subscriber limit reached.");
        }

        // Ensure slot release even if the response ends before the enumerator advances.
        context.Response.OnCompleted(() => subscription.DisposeAsync().AsTask());

        context.Response.Headers["X-Accel-Buffering"] = "no";
        context.Response.Headers.CacheControl = "no-cache, no-transform";

        return TypedResults.ServerSentEvents(StreamEventsAsync(subscription, context.RequestAborted));
    }

    private static async IAsyncEnumerable<SseItem<AdminEventPayload>> StreamEventsAsync(
        AdminEventSubscription subscription,
        [EnumeratorCancellation] CancellationToken ct)
    {
        await using (subscription.ConfigureAwait(false))
        {
            var connected = new AdminEventPayload("connected", DateTimeOffset.UtcNow, new { ok = true });
            yield return new SseItem<AdminEventPayload>(connected, eventType: connected.EventType);

            var reader = subscription.Reader;
            Task<bool>? pendingRead = null;
            while (!ct.IsCancellationRequested)
            {
                pendingRead ??= reader.WaitToReadAsync(ct).AsTask();
                using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var delayTask = Task.Delay(SseHeartbeatInterval, delayCts.Token);

                var completed = await Task.WhenAny(pendingRead, delayTask).ConfigureAwait(false);
                if (completed == delayTask)
                {
                    if (ct.IsCancellationRequested)
                    {
                        yield break;
                    }

                    var heartbeat = new AdminEventPayload("heartbeat", DateTimeOffset.UtcNow, null);
                    yield return new SseItem<AdminEventPayload>(heartbeat, eventType: heartbeat.EventType);
                    continue;
                }

                await delayCts.CancelAsync().ConfigureAwait(false);

                bool hasData;
                try
                {
                    hasData = await pendingRead.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    yield break;
                }

                pendingRead = null;
                if (!hasData)
                {
                    yield break;
                }

                while (reader.TryRead(out var payload))
                {
                    yield return new SseItem<AdminEventPayload>(payload, eventType: payload.EventType);
                }
            }
        }
    }

    private static AdminSessionContext? GetAdminSession(HttpContext context) =>
        context.Items.TryGetValue(ServerConstants.AdminSessionItemKey, out var value)
            ? value as AdminSessionContext
            : null;

    private static CookieOptions BuildAdminCookieOptions(HttpContext context, DateTimeOffset? expiresUtc) => new()
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Path = "/",
        Secure = context.Request.IsHttps,
        Expires = expiresUtc,
        IsEssential = true
    };

    private static IResult MapError(MuaraError error)
    {
        var statusCode = error.ErrorCode switch
        {
            MuaraConstants.ErrorCodes.ValidationFailed => StatusCodes.Status400BadRequest,
            MuaraConstants.ErrorCodes.SsrfBlocked => StatusCodes.Status400BadRequest,
            MuaraConstants.ErrorCodes.StdioCommandBlocked => StatusCodes.Status400BadRequest,
            MuaraConstants.ErrorCodes.InvalidWorkingDirectory => StatusCodes.Status400BadRequest,
            MuaraConstants.ErrorCodes.NotFound => StatusCodes.Status404NotFound,
            MuaraConstants.ErrorCodes.ProfileNotFound => StatusCodes.Status404NotFound,
            MuaraConstants.ErrorCodes.Conflict => StatusCodes.Status409Conflict,
            ServerConstants.ErrorCodes.Unauthorized => StatusCodes.Status401Unauthorized,
            ServerConstants.ErrorCodes.Forbidden => StatusCodes.Status403Forbidden,
            ServerConstants.ErrorCodes.CsrfInvalid => StatusCodes.Status403Forbidden,
            MuaraConstants.ErrorCodes.ProfileScopeMismatch => StatusCodes.Status403Forbidden,
            MuaraConstants.ErrorCodes.StdioDisabled => StatusCodes.Status403Forbidden,
            MuaraConstants.ErrorCodes.DcrDisabled => StatusCodes.Status403Forbidden,
            ServerConstants.ErrorCodes.RateLimited => StatusCodes.Status429TooManyRequests,
            MuaraConstants.ErrorCodes.DcrQuotaExceeded => StatusCodes.Status429TooManyRequests,
            _ => StatusCodes.Status500InternalServerError
        };

        var safeMessage = statusCode == StatusCodes.Status500InternalServerError
            ? "An internal error occurred."
            : error.Message;

        return Results.Json(
            new
            {
                errorCode = error.ErrorCode,
                message = safeMessage,
                validationErrors = error.ValidationErrors
            },
            statusCode: statusCode);
    }

    private static IResult ErrorResult(int statusCode, string errorCode, string message) =>
        Results.Json(new { errorCode, message }, statusCode: statusCode);

    public sealed record LoginRequest(string? Passphrase);
    public sealed record ToggleUpstreamRequest(bool Enabled);
    public sealed record UpstreamToolInspectorItem(
        string Name,
        string? Description,
        string InputSchemaJson,
        bool InputSchemaTruncated,
        bool? ReadOnlyHint);
    public sealed record UpstreamToolInspectorResponse(
        string UpstreamId,
        string Slug,
        string HealthState,
        DateTimeOffset? LastCheckedUtc,
        IReadOnlyList<UpstreamToolInspectorItem> Tools);

    public sealed record UpsertUpstreamRequest(
        string? Slug,
        string DisplayName,
        string? Url = null,
        bool Enabled = true,
        string AuthType = MuaraConstants.AuthTypes.None,
        string? AuthHeaderName = null,
        string? SecretPlaintext = null,
        bool ClearSecret = false,
        string ToolPrefixMode = MuaraConstants.ToolPrefixModes.Auto,
        int DiscoveryTimeoutSec = MuaraConstants.DefaultDiscoveryTimeoutSec,
        int CallTimeoutSec = MuaraConstants.DefaultCallTimeoutSec,
        bool AttachToDefaultProfileOnCreate = true,
        string TransportType = MuaraConstants.TransportTypes.StreamableHttp,
        string? StdioCommand = null,
        IReadOnlyList<string>? StdioArgs = null,
        string? StdioWorkingDir = null,
        IReadOnlyDictionary<string, string>? StdioEnv = null,
        IReadOnlyDictionary<string, string>? StdioSecretEnv = null,
        bool ClearEnvSecrets = false);
}
