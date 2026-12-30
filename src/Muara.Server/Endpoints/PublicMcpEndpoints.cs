using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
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

public sealed record McpRequestAuthContext(string ActorType, string ProfileSlug, string RequestId);

public static partial class PublicMcpEndpoints
{
    [GeneratedRegex(@"^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeProfileSlugRegex();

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
                !SafeProfileSlugRegex().IsMatch(profileSlug)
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

                var clientActive = await db.OAuthClients
                    .AsNoTracking()
                    .AnyAsync(c => c.ClientId == accessToken.ClientId && c.RevokedUtc == null, context.RequestAborted)
                    .ConfigureAwait(false);

                if (!clientActive)
                {
                    await WriteUnauthorizedAsync(context, resourceMetadataUrl).ConfigureAwait(false);
                    return;
                }

                actorType = ServerConstants.ActorTypes.OAuth;
                pinnedProfileSlug = accessToken.ProfileSlug;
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
                context.TraceIdentifier);

            await next(context).ConfigureAwait(false);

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

        var sw = Stopwatch.StartNew();
        var result = await aggregator.CallToolAsync(profileSlug, toolName, args, ct).ConfigureAwait(false);
        sw.Stop();

        string? gatewayUpstream = null;
        string? gatewayErrorCode = null;
        var isGatewayError = McpErrorResultBuilder.IsGatewayError(result);
        if (isGatewayError && result.StructuredContent is { ValueKind: JsonValueKind.Object } structured)
        {
            if (structured.TryGetProperty("upstream", out var upsProp) && upsProp.ValueKind == JsonValueKind.String)
            {
                gatewayUpstream = upsProp.GetString();
            }

            if (structured.TryGetProperty("errorCode", out var errProp) && errProp.ValueKind == JsonValueKind.String)
            {
                gatewayErrorCode = errProp.GetString();
            }
        }

        var decision = result.IsError == true
            ? ServerConstants.Decisions.Error
            : ServerConstants.Decisions.Allow;

        var summary = isGatewayError
            ? $"Tool '{toolName}' failed with gateway error '{gatewayErrorCode ?? "UNKNOWN"}'."
            : result.IsError == true
                ? $"Tool '{toolName}' returned an upstream application error."
                : $"Tool '{toolName}' executed successfully.";

        await auditLogWriter.WriteAsync(
            new AuditLogEntry(
                authContext?.RequestId ?? httpContext?.TraceIdentifier ?? Guid.NewGuid().ToString("N"),
                authContext?.ActorType ?? ServerConstants.ActorTypes.Anonymous,
                profileSlug,
                gatewayUpstream,
                toolName,
                decision,
                gatewayErrorCode,
                sw.ElapsedMilliseconds,
                summary),
            ct).ConfigureAwait(false);

        return result;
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
