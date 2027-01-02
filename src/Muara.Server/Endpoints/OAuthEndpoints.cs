using System.Data;
using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Server.Cli;
using Muara.Server.Features.Auth;
using Muara.Server.Security;
using Muara.Server.Services;

namespace Muara.Server.Endpoints;

public static class OAuthEndpoints
{
    private const int MaxDcrClientNameLength = 128;
    private const int MaxDcrRedirectUris = 10;
    private const int MaxDcrListLength = 8;
    private const int MaxDcrScopeLength = 128;

    private static readonly HashSet<string> AllowedDcrAuthMethods = new(StringComparer.Ordinal)
    {
        "none",
        "client_secret_post",
        "client_secret_basic"
    };

    private static readonly HashSet<string> AllowedDcrGrantTypes = new(StringComparer.Ordinal)
    {
        "authorization_code",
        "refresh_token"
    };

    public static string ResolvePublicBaseUrl(MuaraOptions options, BoundPortsState boundPorts)
    {
        var configured = options.Host.PublicBaseUrl;
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured.Trim().TrimEnd('/');
        }

        var port = boundPorts.PublicPort > 0 ? boundPorts.PublicPort : options.Host.PublicPort;
        return string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{port}");
    }

    public static IEndpointRouteBuilder MapOAuthEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/.well-known/oauth-protected-resource", (
            IOptions<MuaraOptions> options,
            BoundPortsState boundPorts) =>
        {
            var baseUrl = ResolvePublicBaseUrl(options.Value, boundPorts);
            return Results.Ok(BuildProtectedResourceMetadata(baseUrl, $"{baseUrl}/mcp"));
        });

        endpoints.MapGet("/.well-known/oauth-protected-resource/mcp", (
            IOptions<MuaraOptions> options,
            BoundPortsState boundPorts) =>
        {
            var baseUrl = ResolvePublicBaseUrl(options.Value, boundPorts);
            return Results.Ok(BuildProtectedResourceMetadata(baseUrl, $"{baseUrl}/mcp"));
        });

        endpoints.MapGet("/.well-known/oauth-protected-resource/mcp/{profile}", async (
            string profile,
            IDbContextFactory<MuaraDbContext> dbContextFactory,
            IOptions<MuaraOptions> options,
            BoundPortsState boundPorts,
            CancellationToken ct) =>
        {
            await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var exists = await db.Profiles
                .AsNoTracking()
                .AnyAsync(p => p.Slug == profile, ct)
                .ConfigureAwait(false);

            if (!exists)
            {
                return Results.Json(
                    new { errorCode = MuaraConstants.ErrorCodes.ProfileNotFound, message = $"Profile '{profile}' was not found." },
                    statusCode: StatusCodes.Status404NotFound);
            }

            var baseUrl = ResolvePublicBaseUrl(options.Value, boundPorts);
            return Results.Ok(BuildProtectedResourceMetadata(baseUrl, $"{baseUrl}/mcp/{profile}"));
        });

        endpoints.MapGet("/.well-known/oauth-authorization-server", (
            IOptions<MuaraOptions> options,
            IGatewaySettingsProvider settingsProvider,
            BoundPortsState boundPorts) =>
        {
            var baseUrl = ResolvePublicBaseUrl(options.Value, boundPorts);
            var metadata = new Dictionary<string, object?>
            {
                ["issuer"] = baseUrl,
                ["authorization_endpoint"] = $"{baseUrl}/oauth/authorize",
                ["token_endpoint"] = $"{baseUrl}/oauth/token",
                ["revocation_endpoint"] = $"{baseUrl}/oauth/revoke",
                ["response_types_supported"] = new[] { "code" },
                ["grant_types_supported"] = new[] { "authorization_code", "refresh_token" },
                ["code_challenge_methods_supported"] = new[] { "S256" },
                ["token_endpoint_auth_methods_supported"] = new[] { "none", "client_secret_post", "client_secret_basic" },
                ["scopes_supported"] = new[] { ServerConstants.DefaultOAuthScope }
            };

            if (settingsProvider.Current.EnableDynamicClientRegistration)
            {
                metadata["registration_endpoint"] = $"{baseUrl}/oauth/register";
            }

            return Results.Ok(metadata);
        });

        endpoints.MapGet("/oauth/authorize", HandleAuthorizeGetAsync);
        endpoints.MapPost("/oauth/authorize", HandleAuthorizePostAsync);
        endpoints.MapPost("/oauth/token", HandleTokenPostAsync);
        endpoints.MapPost("/oauth/revoke", HandleRevokePostAsync);
        endpoints.MapPost("/oauth/register", HandleRegisterPostAsync);

        return endpoints;
    }

    private static async Task<IResult> HandleRegisterPostAsync(
        HttpContext context,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        DcrRateLimiter dcrRateLimiter,
        IAuditLogWriter auditLogWriter,
        AdminEventBroadcaster eventBroadcaster,
        ILoggerFactory loggerFactory,
        IOptions<MuaraOptions> options,
        IGatewaySettingsProvider settingsProvider,
        CancellationToken ct)
    {
        SetNoStoreHeaders(context.Response);

        var logger = loggerFactory.CreateLogger("Muara.OAuthEndpoints");
        var settings = settingsProvider.Current;
        if (!settings.EnableDynamicClientRegistration)
        {
            logger.LogDebug("Dynamic client registration rejected: DCR is disabled ({TraceId}).", context.TraceIdentifier);
            return OAuthError(
                StatusCodes.Status403Forbidden,
                MuaraConstants.ErrorCodes.DcrDisabled,
                "Dynamic client registration is disabled.");
        }

        var ipKey = ClientIpResolver.ResolveClientIpKey(context, options.Value.Host);
        if (!dcrRateLimiter.TryReserveAttempt(ipKey, out var retryAfter))
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
            logger.LogDebug("Dynamic client registration rejected: rate limit exceeded ({TraceId}).", context.TraceIdentifier);
            return OAuthError(
                StatusCodes.Status429TooManyRequests,
                MuaraConstants.ErrorCodes.DcrQuotaExceeded,
                "Dynamic client registration rate limit exceeded.");
        }

        var parsed = await TryParseDcrRequestAsync(context.Request, settings.AllowedRedirectUriPatterns, ct)
            .ConfigureAwait(false);
        if (!parsed.Success)
        {
            return OAuthError(StatusCodes.Status400BadRequest, parsed.ErrorCode!, parsed.ErrorDescription!);
        }

        var maxClients = Math.Max(0, settings.MaxDynamicOAuthClients);
        var ttlDays = Math.Clamp(settings.DynamicClientTtlDays, 1, 365);
        var now = DateTimeOffset.UtcNow;
        var expiresUtc = now.AddDays(ttlDays);
        var isConfidential = !string.Equals(parsed.TokenEndpointAuthMethod, "none", StringComparison.Ordinal);
        var clientId = TokenCrypto.GenerateClientId();
        var clientSecret = isConfidential ? TokenCrypto.GenerateClientSecret() : null;
        var quotaExceeded = false;

        // Release DB context and write lock BEFORE writing audit log (AuditLogWriter opens its own DbContext).
        await using (var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false))
        {
            var conn = db.Database.GetDbConnection();
            if (conn.State != ConnectionState.Open)
            {
                await conn.OpenAsync(ct).ConfigureAwait(false);
            }

            if (conn is SqliteConnection sqliteConn)
            {
                await using var tx = sqliteConn.BeginTransaction(deferred: false);
                await db.Database.UseTransactionAsync(tx, ct).ConfigureAwait(false);

                quotaExceeded = await IsDynamicClientQuotaReachedAsync(db, maxClients, now, ct).ConfigureAwait(false);
                if (!quotaExceeded)
                {
                    db.OAuthClients.Add(BuildDynamicClientEntity(clientId, clientSecret, parsed, ipKey, now, expiresUtc));
                    await db.SaveChangesAsync(ct).ConfigureAwait(false);
                    await tx.CommitAsync(ct).ConfigureAwait(false);
                }
            }
            else
            {
                await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
                quotaExceeded = await IsDynamicClientQuotaReachedAsync(db, maxClients, now, ct).ConfigureAwait(false);
                if (!quotaExceeded)
                {
                    db.OAuthClients.Add(BuildDynamicClientEntity(clientId, clientSecret, parsed, ipKey, now, expiresUtc));
                    await db.SaveChangesAsync(ct).ConfigureAwait(false);
                    await tx.CommitAsync(ct).ConfigureAwait(false);
                }
            }
        }

        if (quotaExceeded)
        {
            await auditLogWriter.WriteAsync(new AuditLogEntry(
                context.TraceIdentifier,
                ServerConstants.ActorTypes.Anonymous,
                ProfileSlug: null,
                UpstreamSlug: null,
                ToolName: null,
                ServerConstants.Decisions.Deny,
                MuaraConstants.ErrorCodes.DcrQuotaExceeded,
                0,
                "Dynamic client registration rejected: active client quota reached."), ct).ConfigureAwait(false);

            return OAuthError(
                StatusCodes.Status429TooManyRequests,
                MuaraConstants.ErrorCodes.DcrQuotaExceeded,
                "Maximum dynamic OAuth client quota reached.");
        }

        eventBroadcaster.Publish("oauth_clients_changed");

        await auditLogWriter.WriteAsync(new AuditLogEntry(
            context.TraceIdentifier,
            ServerConstants.ActorTypes.Anonymous,
            ProfileSlug: null,
            UpstreamSlug: null,
            ToolName: null,
            ServerConstants.Decisions.Allow,
            ErrorCode: null,
            0,
            $"Dynamic OAuth client '{clientId}' registered ({parsed.TokenEndpointAuthMethod})."), ct).ConfigureAwait(false);

        var response = new Dictionary<string, object?>
        {
            ["client_id"] = clientId,
            ["client_id_issued_at"] = now.ToUnixTimeSeconds(),
            ["client_name"] = parsed.ClientName,
            ["redirect_uris"] = parsed.RedirectUris,
            ["token_endpoint_auth_method"] = parsed.TokenEndpointAuthMethod,
            ["grant_types"] = parsed.GrantTypes,
            ["response_types"] = parsed.ResponseTypes
        };

        if (isConfidential)
        {
            response["client_secret"] = clientSecret;
            response["client_secret_expires_at"] = expiresUtc.ToUnixTimeSeconds();
        }

        return Results.Json(response, statusCode: StatusCodes.Status201Created);
    }

    private static async Task<bool> IsDynamicClientQuotaReachedAsync(
        MuaraDbContext db,
        int maxClients,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var candidateExpiries = await db.OAuthClients
            .AsNoTracking()
            .Where(c => c.IsDynamic && c.RevokedUtc == null)
            .Select(c => c.ExpiresUtc)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var activeCount = candidateExpiries.Count(exp => !IsExpiredUtc(exp, nowUtc));
        return activeCount >= maxClients;
    }

    private static OAuthClientEntity BuildDynamicClientEntity(
        string clientId,
        string? clientSecret,
        DcrParseResult parsed,
        string ipKey,
        DateTimeOffset now,
        DateTimeOffset expiresUtc) => new()
        {
            ClientId = clientId,
            ClientName = parsed.ClientName!,
            ClientSecretHash = clientSecret is null ? null : TokenCrypto.ComputeSha256Hex(clientSecret),
            RedirectUrisJson = JsonSerializer.Serialize(parsed.RedirectUris),
            GrantTypesJson = JsonSerializer.Serialize(parsed.GrantTypes),
            AllowedProfileSlug = null,
            IsDynamic = true,
            TokenEndpointAuthMethod = parsed.TokenEndpointAuthMethod!,
            ExpiresUtc = expiresUtc.ToString("O", CultureInfo.InvariantCulture),
            ClientIpHash = TokenCrypto.ComputeSaltedSha256(ipKey),
            CreatedUtc = now.ToString("O", CultureInfo.InvariantCulture),
            RevokedUtc = null
        };

    private static async Task<DcrParseResult> TryParseDcrRequestAsync(
        HttpRequest request,
        IReadOnlyList<string> allowedPatterns,
        CancellationToken ct)
    {
        if (!request.HasJsonContentType())
        {
            return DcrParseResult.Fail("invalid_client_metadata", "JSON content type required.");
        }

        JsonDocument doc;
        try
        {
            doc = await JsonDocument.ParseAsync(
                request.Body,
                new JsonDocumentOptions { MaxDepth = 8 },
                ct).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            return DcrParseResult.Fail("invalid_client_metadata", "Request body must be valid JSON.");
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return DcrParseResult.Fail("invalid_client_metadata", "Request body must be a JSON object.");
            }

            if (!root.TryGetProperty("client_name", out var clientNameEl) ||
                clientNameEl.ValueKind != JsonValueKind.String)
            {
                return DcrParseResult.Fail("invalid_client_metadata", "client_name must be a non-empty string.");
            }

            var clientName = clientNameEl.GetString()?.Trim();
            if (string.IsNullOrEmpty(clientName) ||
                clientName.Length > MaxDcrClientNameLength ||
                ContainsControlChars(clientName))
            {
                return DcrParseResult.Fail("invalid_client_metadata", "client_name is empty, too long, or contains invalid characters.");
            }

            if (!root.TryGetProperty("redirect_uris", out var redirectUrisEl) ||
                redirectUrisEl.ValueKind != JsonValueKind.Array)
            {
                return DcrParseResult.Fail("invalid_redirect_uri", "redirect_uris must be a non-empty array of strings.");
            }

            var rawRedirectCount = redirectUrisEl.GetArrayLength();
            if (rawRedirectCount is < 1 or > MaxDcrRedirectUris)
            {
                return DcrParseResult.Fail("invalid_redirect_uri", $"redirect_uris must contain between 1 and {MaxDcrRedirectUris} entries.");
            }

            var redirectUris = new List<string>(rawRedirectCount);
            var seenUris = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in redirectUrisEl.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String)
                {
                    return DcrParseResult.Fail("invalid_redirect_uri", "Every redirect_uri must be a string.");
                }

                var trimmedUri = item.GetString()?.Trim();
                if (string.IsNullOrEmpty(trimmedUri) || trimmedUri.Contains('*', StringComparison.Ordinal))
                {
                    return DcrParseResult.Fail("invalid_redirect_uri", "Redirect URI must not be empty or contain wildcards.");
                }

                if (!RedirectUriValidator.TryValidateRedirectUri(trimmedUri, allowedPatterns, out _, out var uriError))
                {
                    return DcrParseResult.Fail("invalid_redirect_uri", uriError ?? "Redirect URI is not permitted.");
                }

                if (seenUris.Add(trimmedUri))
                {
                    redirectUris.Add(trimmedUri);
                }
            }

            var authMethod = "none";
            if (root.TryGetProperty("token_endpoint_auth_method", out var authMethodEl) &&
                authMethodEl.ValueKind != JsonValueKind.Null)
            {
                if (authMethodEl.ValueKind != JsonValueKind.String)
                {
                    return DcrParseResult.Fail("invalid_client_metadata", "token_endpoint_auth_method must be a string.");
                }

                var candidate = authMethodEl.GetString()?.Trim() ?? string.Empty;
                if (!AllowedDcrAuthMethods.Contains(candidate))
                {
                    return DcrParseResult.Fail(
                        "invalid_client_metadata",
                        "token_endpoint_auth_method must be 'none', 'client_secret_post', or 'client_secret_basic'.");
                }

                authMethod = candidate;
            }

            IReadOnlyList<string> grantTypes = ["authorization_code", "refresh_token"];
            if (root.TryGetProperty("grant_types", out var grantTypesEl) &&
                grantTypesEl.ValueKind != JsonValueKind.Null)
            {
                if (!TryParseBoundedStringArray(grantTypesEl, MaxDcrListLength, out var parsedGrants) ||
                    parsedGrants.Count == 0 ||
                    parsedGrants.Any(g => !AllowedDcrGrantTypes.Contains(g)) ||
                    !parsedGrants.Contains("authorization_code", StringComparer.Ordinal))
                {
                    return DcrParseResult.Fail(
                        "invalid_client_metadata",
                        "grant_types must contain 'authorization_code' and optionally 'refresh_token'.");
                }

                grantTypes = parsedGrants;
            }

            IReadOnlyList<string> responseTypes = ["code"];
            if (root.TryGetProperty("response_types", out var responseTypesEl) &&
                responseTypesEl.ValueKind != JsonValueKind.Null)
            {
                if (!TryParseBoundedStringArray(responseTypesEl, MaxDcrListLength, out var parsedResponses) ||
                    parsedResponses.Count != 1 ||
                    !string.Equals(parsedResponses[0], "code", StringComparison.Ordinal))
                {
                    return DcrParseResult.Fail("invalid_client_metadata", "Only response_types=['code'] is supported.");
                }

                responseTypes = parsedResponses;
            }

            if (root.TryGetProperty("scope", out var scopeEl) &&
                scopeEl.ValueKind != JsonValueKind.Null)
            {
                if (scopeEl.ValueKind != JsonValueKind.String)
                {
                    return DcrParseResult.Fail("invalid_client_metadata", "scope must be a string.");
                }

                var scopeRaw = scopeEl.GetString()?.Trim() ?? string.Empty;
                if (scopeRaw.Length > MaxDcrScopeLength || ContainsControlChars(scopeRaw))
                {
                    return DcrParseResult.Fail("invalid_client_metadata", "scope exceeds maximum length or contains invalid characters.");
                }

                if (scopeRaw.Length > 0)
                {
                    var tokens = scopeRaw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (tokens.Any(t => !string.Equals(t, ServerConstants.DefaultOAuthScope, StringComparison.Ordinal)))
                    {
                        return DcrParseResult.Fail("invalid_client_metadata", "Requested scope is not supported.");
                    }
                }
            }

            return DcrParseResult.Ok(clientName, redirectUris, authMethod, grantTypes, responseTypes);
        }
    }

    private static bool TryParseBoundedStringArray(
        JsonElement element,
        int maxCount,
        out List<string> values)
    {
        values = [];
        if (element.ValueKind != JsonValueKind.Array || element.GetArrayLength() > maxCount)
        {
            return false;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var value = item.GetString()?.Trim();
            if (string.IsNullOrEmpty(value) || ContainsControlChars(value))
            {
                return false;
            }

            if (seen.Add(value))
            {
                values.Add(value);
            }
        }

        return true;
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsClientExpired(OAuthClientEntity client, DateTimeOffset nowUtc) =>
        IsExpiredUtc(client.ExpiresUtc, nowUtc);

    internal static bool IsExpiredUtc(string? rawUtc, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(rawUtc))
        {
            return false;
        }

        return !DateTimeOffset.TryParse(rawUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed) ||
               parsed <= nowUtc;
    }

    private static object BuildProtectedResourceMetadata(string baseUrl, string resource) => new
    {
        resource,
        authorization_servers = new[] { baseUrl },
        bearer_methods_supported = new[] { "header" },
        scopes_supported = new[] { ServerConstants.DefaultOAuthScope }
    };

    private static async Task<IResult> HandleAuthorizeGetAsync(
        HttpContext context,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        AuthRateLimiter rateLimiter,
        IOptions<MuaraOptions> options,
        IGatewaySettingsProvider settingsProvider,
        BoundPortsState boundPorts,
        CancellationToken ct)
    {
        var ipKey = ClientIpResolver.ResolveClientIpKey(context, options.Value.Host);
        if (rateLimiter.IsRateLimited(ipKey, out var retryAfter))
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
            return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
        }

        var req = new AuthorizeRequest(
            ResponseType: context.Request.Query["response_type"].ToString(),
            ClientId: context.Request.Query["client_id"].ToString(),
            RedirectUri: context.Request.Query["redirect_uri"].ToString(),
            Scope: context.Request.Query["scope"].ToString(),
            State: context.Request.Query["state"].ToString(),
            CodeChallenge: context.Request.Query["code_challenge"].ToString(),
            CodeChallengeMethod: context.Request.Query["code_challenge_method"].ToString(),
            Resource: context.Request.Query["resource"].ToString());

        var validated = await ValidateAuthorizeRequestAsync(
                req,
                dbContextFactory,
                options.Value,
                settingsProvider.Current.AllowedRedirectUriPatterns,
                boundPorts,
                ct)
            .ConfigureAwait(false);

        if (!validated.Success)
        {
            return OAuthError(validated.StatusCode, validated.ErrorCode!, validated.ErrorDescription!);
        }

        var csrfNonce = TokenCrypto.GenerateNonce();
        context.Response.Cookies.Append(
            ServerConstants.OAuthCsrfCookieName,
            csrfNonce,
            BuildOAuthCsrfCookieOptions(context));

        return RenderConsentHtml(
            StatusCodes.Status200OK,
            context,
            validated.Client!.ClientName,
            validated.ProfileSlug!,
            validated.ParsedRedirectUri!,
            req,
            csrfNonce,
            errorMessage: null);
    }

    private static async Task<IResult> HandleAuthorizePostAsync(
        HttpContext context,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        AuthRateLimiter rateLimiter,
        IAuditLogWriter auditLogWriter,
        IOptions<MuaraOptions> options,
        IGatewaySettingsProvider settingsProvider,
        BoundPortsState boundPorts,
        CancellationToken ct)
    {
        var ipKey = ClientIpResolver.ResolveClientIpKey(context, options.Value.Host);
        if (rateLimiter.IsRateLimited(ipKey, out var retryAfter))
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
            return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
        }

        if (!DualPortIsolationMiddleware.IsAllowedSecFetchSite(context.Request.Headers["Sec-Fetch-Site"]) ||
            !IsAllowedConsentOrigin(context.Request, options.Value, boundPorts))
        {
            return OAuthError(StatusCodes.Status403Forbidden, "access_denied", "Cross-origin consent submission rejected.");
        }

        if (!context.Request.HasFormContentType)
        {
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_request", "Form content type required.");
        }

        var form = await context.Request.ReadFormAsync(ct).ConfigureAwait(false);
        var csrfCookie = context.Request.Cookies.TryGetValue(ServerConstants.OAuthCsrfCookieName, out var cookieVal)
            ? cookieVal
            : null;
        var csrfForm = form["csrf_token"].ToString();

        if (string.IsNullOrEmpty(csrfCookie) ||
            string.IsNullOrEmpty(csrfForm) ||
            !TokenCrypto.FixedTimeEquals(csrfCookie, csrfForm))
        {
            return OAuthError(StatusCodes.Status403Forbidden, "access_denied", "Invalid CSRF token.");
        }

        var req = new AuthorizeRequest(
            ResponseType: form["response_type"].ToString(),
            ClientId: form["client_id"].ToString(),
            RedirectUri: form["redirect_uri"].ToString(),
            Scope: form["scope"].ToString(),
            State: form["state"].ToString(),
            CodeChallenge: form["code_challenge"].ToString(),
            CodeChallengeMethod: form["code_challenge_method"].ToString(),
            Resource: form["resource"].ToString());

        var validated = await ValidateAuthorizeRequestAsync(
                req,
                dbContextFactory,
                options.Value,
                settingsProvider.Current.AllowedRedirectUriPatterns,
                boundPorts,
                ct)
            .ConfigureAwait(false);

        if (!validated.Success)
        {
            return OAuthError(validated.StatusCode, validated.ErrorCode!, validated.ErrorDescription!);
        }

        var action = form["action"].ToString();
        if (!string.Equals(action, "approve", StringComparison.Ordinal) &&
            !string.Equals(action, "deny", StringComparison.Ordinal))
        {
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_request", "Action must be 'approve' or 'deny'.");
        }

        if (string.Equals(action, "deny", StringComparison.Ordinal))
        {
            ClearOAuthCsrfCookie(context);
            var denyParams = new Dictionary<string, string?> { ["error"] = "access_denied" };
            if (!string.IsNullOrEmpty(req.State))
            {
                denyParams["state"] = req.State;
            }

            await auditLogWriter.WriteAsync(new AuditLogEntry(
                context.TraceIdentifier,
                ServerConstants.ActorTypes.Anonymous,
                validated.ProfileSlug,
                UpstreamSlug: null,
                ToolName: null,
                ServerConstants.Decisions.Deny,
                "ACCESS_DENIED",
                0,
                $"OAuth consent denied for client '{validated.Client!.ClientId}'."), ct).ConfigureAwait(false);

            return RenderRedirectTrampolineHtml(
                context,
                QueryHelpers.AddQueryString(req.RedirectUri, denyParams),
                validated.Client!.ClientName);
        }

        if (!rateLimiter.TryReserveAttempt(ipKey, out var reserveRetryAfter))
        {
            context.Response.Headers.RetryAfter = reserveRetryAfter.ToString(CultureInfo.InvariantCulture);
            return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
        }

        var passphrase = form["passphrase"].ToString();
        if (!PassphraseHasher.Verify(passphrase, options.Value.Security.OwnerPassphraseHash))
        {
            await auditLogWriter.WriteAsync(new AuditLogEntry(
                context.TraceIdentifier,
                ServerConstants.ActorTypes.Anonymous,
                validated.ProfileSlug,
                UpstreamSlug: null,
                ToolName: null,
                ServerConstants.Decisions.Deny,
                ServerConstants.ErrorCodes.Unauthorized,
                0,
                $"OAuth consent passphrase rejected for client '{validated.Client!.ClientId}'."), ct).ConfigureAwait(false);

            if (rateLimiter.IsRateLimited(ipKey, out var retryNow))
            {
                context.Response.Headers.RetryAfter = retryNow.ToString(CultureInfo.InvariantCulture);
                return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
            }

            return RenderConsentHtml(
                StatusCodes.Status401Unauthorized,
                context,
                validated.Client!.ClientName,
                validated.ProfileSlug!,
                validated.ParsedRedirectUri!,
                req,
                csrfCookie,
                errorMessage: "Invalid passphrase.");
        }

        rateLimiter.Reset(ipKey);
        ClearOAuthCsrfCookie(context);

        var code = TokenCrypto.GenerateAuthCode();
        var now = DateTimeOffset.UtcNow;
        const string effectiveScope = ServerConstants.DefaultOAuthScope;

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        db.OAuthAuthCodes.Add(new OAuthAuthCodeEntity
        {
            CodeHash = TokenCrypto.ComputeSha256Hex(code),
            ClientId = validated.Client!.ClientId,
            RedirectUri = req.RedirectUri,
            CodeChallenge = req.CodeChallenge,
            CodeChallengeMethod = "S256",
            Scope = effectiveScope,
            ProfileSlug = validated.ProfileSlug!,
            ExpiresUtc = now.AddSeconds(ServerConstants.AuthCodeTtlSeconds).ToString("O", CultureInfo.InvariantCulture),
            ConsumedUtc = null
        });
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        await auditLogWriter.WriteAsync(new AuditLogEntry(
            context.TraceIdentifier,
            ServerConstants.ActorTypes.OAuth,
            validated.ProfileSlug,
            UpstreamSlug: null,
            ToolName: null,
            ServerConstants.Decisions.Allow,
            ErrorCode: null,
            0,
            $"OAuth authorization code issued for client '{validated.Client.ClientId}'."), ct).ConfigureAwait(false);

        var successParams = new Dictionary<string, string?> { ["code"] = code };
        if (!string.IsNullOrEmpty(req.State))
        {
            successParams["state"] = req.State;
        }

        return RenderRedirectTrampolineHtml(
            context,
            QueryHelpers.AddQueryString(req.RedirectUri, successParams),
            validated.Client.ClientName);
    }

    private static async Task<IResult> HandleTokenPostAsync(
        HttpContext context,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        AuthRateLimiter rateLimiter,
        IAuditLogWriter auditLogWriter,
        IOptions<MuaraOptions> options,
        IGatewaySettingsProvider settingsProvider,
        BoundPortsState boundPorts,
        CancellationToken ct)
    {
        SetNoStoreHeaders(context.Response);

        var ipKey = ClientIpResolver.ResolveClientIpKey(context, options.Value.Host);
        if (rateLimiter.IsRateLimited(ipKey, out var retryAfter))
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
            return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
        }

        if (!context.Request.HasFormContentType)
        {
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_request", "Form content type required.");
        }

        var form = await context.Request.ReadFormAsync(ct).ConfigureAwait(false);
        var clientAuth = TryExtractClientCredentials(context.Request, form);
        if (!clientAuth.Success)
        {
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(clientAuth.StatusCode, clientAuth.ErrorCode!, clientAuth.ErrorDescription!);
        }

        OAuthClientEntity? client;
        var grantType = form["grant_type"].ToString();
        var rawResource = form["resource"].ToString();
        var baseUrl = ResolvePublicBaseUrl(options.Value, boundPorts);
        var settings = settingsProvider.Current;

        await using (var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false))
        {
            client = await db.OAuthClients
                .AsNoTracking()
                .FirstOrDefaultAsync(c => c.ClientId == clientAuth.ClientId && c.RevokedUtc == null, ct)
                .ConfigureAwait(false);

            if (client is null || IsClientExpired(client, DateTimeOffset.UtcNow) || !ValidateClientAuthentication(client, clientAuth))
            {
                if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
                {
                    return limited;
                }

                context.Response.Headers.WWWAuthenticate = "Basic realm=\"muara\"";
                return OAuthError(StatusCodes.Status401Unauthorized, "invalid_client", "Client authentication failed.");
            }

            if (string.Equals(grantType, "authorization_code", StringComparison.Ordinal))
            {
                return await HandleAuthorizationCodeGrantAsync(
                    context,
                    db,
                    client,
                    form,
                    rawResource,
                    baseUrl,
                    settings,
                    rateLimiter,
                    ipKey,
                    ct).ConfigureAwait(false);
            }

            if (string.Equals(grantType, "refresh_token", StringComparison.Ordinal))
            {
                if (OAuthClientJsonHelper.HasRefreshTokenGrant(client.GrantTypesJson))
                {
                    return await HandleRefreshTokenGrantAsync(
                        context,
                        db,
                        client,
                        form,
                        rawResource,
                        baseUrl,
                        settings,
                        rateLimiter,
                        ipKey,
                        ct).ConfigureAwait(false);
                }
            }
            else
            {
                return OAuthError(StatusCodes.Status400BadRequest, "unsupported_grant_type", "Grant type is not supported.");
            }
        }

        // DB context released before AuditLogWriter opens its own DbContext.
        await auditLogWriter.WriteAsync(new AuditLogEntry(
            context.TraceIdentifier,
            ServerConstants.ActorTypes.OAuth,
            ProfileSlug: client.AllowedProfileSlug,
            UpstreamSlug: null,
            ToolName: "oauth.token",
            ServerConstants.Decisions.Deny,
            ErrorCode: "unauthorized_client",
            DurationMs: 0,
            Summary: "Refresh token grant denied: client is not authorized for refresh_token.",
            TransportType: null,
            ClientId: client.ClientId,
            ActorName: client.ClientName), ct).ConfigureAwait(false);

        return OAuthError(
            StatusCodes.Status400BadRequest,
            "unauthorized_client",
            "Client is not authorized for refresh_token grant.");
    }

    private static async Task<IResult> HandleAuthorizationCodeGrantAsync(
        HttpContext context,
        MuaraDbContext db,
        OAuthClientEntity client,
        IFormCollection form,
        string rawResource,
        string baseUrl,
        GatewaySettingsSnapshot settings,
        AuthRateLimiter rateLimiter,
        string ipKey,
        CancellationToken ct)
    {
        var code = form["code"].ToString();
        var redirectUri = form["redirect_uri"].ToString();
        var codeVerifier = form["code_verifier"].ToString();

        if (string.IsNullOrWhiteSpace(code) ||
            string.IsNullOrWhiteSpace(redirectUri) ||
            string.IsNullOrWhiteSpace(codeVerifier))
        {
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_request", "Missing required authorization_code parameters.");
        }

        var codeHash = TokenCrypto.ComputeSha256Hex(code);
        var authCode = await db.OAuthAuthCodes
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CodeHash == codeHash, ct)
            .ConfigureAwait(false);

        if (authCode is null ||
            authCode.ConsumedUtc is not null ||
            !string.Equals(authCode.ClientId, client.ClientId, StringComparison.Ordinal) ||
            !string.Equals(authCode.RedirectUri, redirectUri, StringComparison.Ordinal) ||
            !string.Equals(authCode.CodeChallengeMethod, "S256", StringComparison.Ordinal))
        {
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(StatusCodes.Status400BadRequest, "invalid_grant", "Authorization code is invalid or already used.");
        }

        if (!DateTimeOffset.TryParse(authCode.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var expiresUtc) ||
            expiresUtc <= DateTimeOffset.UtcNow)
        {
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(StatusCodes.Status400BadRequest, "invalid_grant", "Authorization code has expired.");
        }

        if (!TokenCrypto.VerifyPkceS256(codeVerifier, authCode.CodeChallenge))
        {
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(StatusCodes.Status400BadRequest, "invalid_grant", "PKCE verification failed.");
        }

        if (!string.IsNullOrWhiteSpace(rawResource))
        {
            if (!TryResolveResourceProfile(rawResource, baseUrl, out var requestedProfile, out _) ||
                !string.Equals(requestedProfile, authCode.ProfileSlug, StringComparison.Ordinal))
            {
                return OAuthError(StatusCodes.Status400BadRequest, "invalid_target", "Requested resource does not match authorization code target.");
            }
        }

        var profileExists = await db.Profiles
            .AsNoTracking()
            .AnyAsync(p => p.Slug == authCode.ProfileSlug, ct)
            .ConfigureAwait(false);

        if (!profileExists)
        {
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_target", "Target profile no longer exists.");
        }

        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O", CultureInfo.InvariantCulture);

        await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
        var consumed = await db.OAuthAuthCodes
            .Where(c => c.CodeHash == codeHash && c.ConsumedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(c => c.ConsumedUtc, nowIso),
                ct)
            .ConfigureAwait(false);

        if (consumed == 0)
        {
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(StatusCodes.Status400BadRequest, "invalid_grant", "Authorization code has already been consumed.");
        }

        var familyId = TokenCrypto.GenerateFamilyId();
        var allowRefreshToken = OAuthClientJsonHelper.HasRefreshTokenGrant(client.GrantTypesJson);
        var pair = MintTokenPair(
            db,
            client.ClientId,
            authCode.Scope,
            authCode.ProfileSlug,
            familyId,
            now,
            settings,
            includeRefreshToken: allowRefreshToken);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);

        var response = new Dictionary<string, object?>
        {
            ["access_token"] = pair.AccessToken,
            ["token_type"] = "Bearer",
            ["expires_in"] = pair.ExpiresInSeconds,
            ["scope"] = authCode.Scope
        };

        if (pair.RefreshToken is not null)
        {
            response["refresh_token"] = pair.RefreshToken;
        }

        return Results.Ok(response);
    }

    private static async Task<IResult> HandleRefreshTokenGrantAsync(
        HttpContext context,
        MuaraDbContext db,
        OAuthClientEntity client,
        IFormCollection form,
        string rawResource,
        string baseUrl,
        GatewaySettingsSnapshot settings,
        AuthRateLimiter rateLimiter,
        string ipKey,
        CancellationToken ct)
    {
        var refreshToken = form["refresh_token"].ToString();
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_request", "Missing refresh_token.");
        }

        var rtHash = TokenCrypto.ComputeSha256Hex(refreshToken);
        var tokenRow = await db.OAuthTokens
            .AsNoTracking()
            .FirstOrDefaultAsync(t => t.TokenHash == rtHash && t.TokenType == ServerConstants.TokenTypes.Refresh, ct)
            .ConfigureAwait(false);

        if (tokenRow is null || !string.Equals(tokenRow.ClientId, client.ClientId, StringComparison.Ordinal))
        {
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(StatusCodes.Status400BadRequest, "invalid_grant", "Refresh token is invalid.");
        }

        var now = DateTimeOffset.UtcNow;
        var nowIso = now.ToString("O", CultureInfo.InvariantCulture);

        if (tokenRow.RevokedUtc is not null)
        {
            // Reuse of a rotated/revoked refresh token compromises the entire family.
            await RevokeFamilyAsync(db, tokenRow.FamilyId, nowIso, ct).ConfigureAwait(false);
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(StatusCodes.Status400BadRequest, "invalid_grant", "Refresh token has been revoked.");
        }

        if (!DateTimeOffset.TryParse(tokenRow.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var expiresUtc) ||
            expiresUtc <= now)
        {
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(StatusCodes.Status400BadRequest, "invalid_grant", "Refresh token has expired.");
        }

        if (!string.IsNullOrWhiteSpace(rawResource))
        {
            if (!TryResolveResourceProfile(rawResource, baseUrl, out var requestedProfile, out _) ||
                !string.Equals(requestedProfile, tokenRow.ProfileSlug, StringComparison.Ordinal))
            {
                return OAuthError(StatusCodes.Status400BadRequest, "invalid_target", "Requested resource does not match token target.");
            }
        }

        var profileExists = await db.Profiles
            .AsNoTracking()
            .AnyAsync(p => p.Slug == tokenRow.ProfileSlug, ct)
            .ConfigureAwait(false);

        if (!profileExists)
        {
            await RevokeFamilyAsync(db, tokenRow.FamilyId, nowIso, ct).ConfigureAwait(false);
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_target", "Target profile no longer exists.");
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
        var revoked = await db.OAuthTokens
            .Where(t => t.TokenHash == rtHash && t.RevokedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(t => t.RevokedUtc, nowIso),
                ct)
            .ConfigureAwait(false);

        if (revoked == 0)
        {
            await RevokeFamilyAsync(db, tokenRow.FamilyId, nowIso, ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
            if (RecordFailureAndCheckLimit(rateLimiter, ipKey, context) is { } limited)
            {
                return limited;
            }

            return OAuthError(StatusCodes.Status400BadRequest, "invalid_grant", "Refresh token has already been rotated.");
        }

        var pair = MintTokenPair(
            db,
            client.ClientId,
            tokenRow.Scope,
            tokenRow.ProfileSlug,
            tokenRow.FamilyId,
            now,
            settings,
            includeRefreshToken: true);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);

        return Results.Ok(new
        {
            access_token = pair.AccessToken,
            token_type = "Bearer",
            expires_in = pair.ExpiresInSeconds,
            refresh_token = pair.RefreshToken,
            scope = tokenRow.Scope
        });
    }

    private static async Task<IResult> HandleRevokePostAsync(
        HttpContext context,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        AuthRateLimiter rateLimiter,
        IOptions<MuaraOptions> options,
        CancellationToken ct)
    {
        SetNoStoreHeaders(context.Response);

        var ipKey = ClientIpResolver.ResolveClientIpKey(context, options.Value.Host);
        if (rateLimiter.IsRateLimited(ipKey, out var retryAfter))
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
            return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
        }

        if (!context.Request.HasFormContentType)
        {
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_request", "Form content type required.");
        }

        var form = await context.Request.ReadFormAsync(ct).ConfigureAwait(false);
        var rawToken = form["token"].ToString();
        if (string.IsNullOrWhiteSpace(rawToken))
        {
            return OAuthError(StatusCodes.Status400BadRequest, "invalid_request", "Missing token parameter.");
        }

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);

        string? authorizedClientId = null;
        var hasBasic = context.Request.Headers.Authorization.ToString().StartsWith("Basic ", StringComparison.OrdinalIgnoreCase);
        var hasBearer = context.Request.Headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase);

        if (hasBearer)
        {
            var bearer = context.Request.Headers.Authorization.ToString()["Bearer ".Length..].Trim();
            if (!string.IsNullOrEmpty(bearer))
            {
                var now = DateTimeOffset.UtcNow;
                var bearerHash = TokenCrypto.ComputeSha256Hex(bearer);
                var bearerRow = await db.OAuthTokens
                    .AsNoTracking()
                    .FirstOrDefaultAsync(
                        t => t.TokenHash == bearerHash &&
                             t.TokenType == ServerConstants.TokenTypes.Access &&
                             t.RevokedUtc == null,
                        ct)
                    .ConfigureAwait(false);

                if (bearerRow is not null &&
                    DateTimeOffset.TryParse(bearerRow.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var bearerExpiry) &&
                    bearerExpiry > now)
                {
                    var clientMeta = await db.OAuthClients
                        .AsNoTracking()
                        .Where(c => c.ClientId == bearerRow.ClientId && c.RevokedUtc == null)
                        .Select(c => new { c.ExpiresUtc })
                        .FirstOrDefaultAsync(ct)
                        .ConfigureAwait(false);

                    if (clientMeta is not null && !IsExpiredUtc(clientMeta.ExpiresUtc, now))
                    {
                        authorizedClientId = bearerRow.ClientId;
                    }
                }
            }

            if (authorizedClientId is null)
            {
                var blocked = rateLimiter.RecordFailure(ipKey);
                if (blocked && rateLimiter.IsRateLimited(ipKey, out var retryNow))
                {
                    context.Response.Headers.RetryAfter = retryNow.ToString(CultureInfo.InvariantCulture);
                    return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
                }

                return OAuthError(StatusCodes.Status401Unauthorized, "invalid_client", "Bearer authentication failed.");
            }

            rateLimiter.Reset(ipKey);
        }
        else if (hasBasic || form.ContainsKey("client_id"))
        {
            var clientAuth = TryExtractClientCredentials(context.Request, form);
            if (!clientAuth.Success)
            {
                var blocked = rateLimiter.RecordFailure(ipKey);
                if (blocked && rateLimiter.IsRateLimited(ipKey, out var retryNow))
                {
                    context.Response.Headers.RetryAfter = retryNow.ToString(CultureInfo.InvariantCulture);
                    return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
                }

                return OAuthError(clientAuth.StatusCode, clientAuth.ErrorCode!, clientAuth.ErrorDescription!);
            }

            var client = await db.OAuthClients
                .AsNoTracking()
                .FirstOrDefaultAsync(c => c.ClientId == clientAuth.ClientId && c.RevokedUtc == null, ct)
                .ConfigureAwait(false);

            if (client is null || IsClientExpired(client, DateTimeOffset.UtcNow) || !ValidateClientAuthentication(client, clientAuth))
            {
                var blocked = rateLimiter.RecordFailure(ipKey);
                if (blocked && rateLimiter.IsRateLimited(ipKey, out var retryNow))
                {
                    context.Response.Headers.RetryAfter = retryNow.ToString(CultureInfo.InvariantCulture);
                    return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
                }

                context.Response.Headers.WWWAuthenticate = "Basic realm=\"muara\"";
                return OAuthError(StatusCodes.Status401Unauthorized, "invalid_client", "Client authentication failed.");
            }

            rateLimiter.Reset(ipKey);
            authorizedClientId = client.ClientId;
        }
        else
        {
            return OAuthError(StatusCodes.Status401Unauthorized, "invalid_client", "Client or Bearer authentication required.");
        }

        if (authorizedClientId is not null)
        {
            var tokenHash = TokenCrypto.ComputeSha256Hex(rawToken);
            var target = await db.OAuthTokens
                .AsNoTracking()
                .FirstOrDefaultAsync(t => t.TokenHash == tokenHash && t.ClientId == authorizedClientId, ct)
                .ConfigureAwait(false);

            if (target is not null)
            {
                var nowIso = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
                if (string.Equals(target.TokenType, ServerConstants.TokenTypes.Refresh, StringComparison.Ordinal))
                {
                    await RevokeFamilyAsync(db, target.FamilyId, nowIso, ct).ConfigureAwait(false);
                }
                else
                {
                    await db.OAuthTokens
                        .Where(t => t.TokenHash == tokenHash && t.RevokedUtc == null)
                        .ExecuteUpdateAsync(
                            setters => setters.SetProperty(t => t.RevokedUtc, nowIso),
                            ct)
                        .ConfigureAwait(false);
                }
            }
        }

        // RFC 7009: always return 200 OK to avoid revealing token existence.
        return Results.Ok();
    }

    private static (string AccessToken, string? RefreshToken, int ExpiresInSeconds) MintTokenPair(
        MuaraDbContext db,
        string clientId,
        string scope,
        string profileSlug,
        string familyId,
        DateTimeOffset now,
        GatewaySettingsSnapshot settings,
        bool includeRefreshToken)
    {
        var accessTtlMinutes = Math.Max(1, settings.AccessTokenTtlMinutes);
        var refreshTtlDays = Math.Max(1, settings.RefreshTokenTtlDays);
        var accessToken = TokenCrypto.GenerateAccessToken();
        string? refreshToken = includeRefreshToken ? TokenCrypto.GenerateRefreshToken() : null;
        var createdIso = now.ToString("O", CultureInfo.InvariantCulture);

        db.OAuthTokens.Add(new OAuthTokenEntity
        {
            TokenHash = TokenCrypto.ComputeSha256Hex(accessToken),
            TokenType = ServerConstants.TokenTypes.Access,
            ClientId = clientId,
            Scope = scope,
            ProfileSlug = profileSlug,
            FamilyId = familyId,
            ExpiresUtc = now.AddMinutes(accessTtlMinutes).ToString("O", CultureInfo.InvariantCulture),
            RevokedUtc = null,
            CreatedUtc = createdIso
        });

        if (refreshToken is not null)
        {
            db.OAuthTokens.Add(new OAuthTokenEntity
            {
                TokenHash = TokenCrypto.ComputeSha256Hex(refreshToken),
                TokenType = ServerConstants.TokenTypes.Refresh,
                ClientId = clientId,
                Scope = scope,
                ProfileSlug = profileSlug,
                FamilyId = familyId,
                ExpiresUtc = now.AddDays(refreshTtlDays).ToString("O", CultureInfo.InvariantCulture),
                RevokedUtc = null,
                CreatedUtc = createdIso
            });
        }

        return (accessToken, refreshToken, accessTtlMinutes * 60);
    }

    private static IResult? RecordFailureAndCheckLimit(
        AuthRateLimiter rateLimiter,
        string ipKey,
        HttpContext context)
    {
        if (rateLimiter.RecordFailure(ipKey) && rateLimiter.IsRateLimited(ipKey, out var retryNow))
        {
            context.Response.Headers.RetryAfter = retryNow.ToString(CultureInfo.InvariantCulture);
            return OAuthError(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many failed attempts.");
        }

        return null;
    }

    private static Task<int> RevokeFamilyAsync(
        MuaraDbContext db,
        string familyId,
        string revokedIso,
        CancellationToken ct) =>
        db.OAuthTokens
            .Where(t => t.FamilyId == familyId && t.RevokedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(t => t.RevokedUtc, revokedIso),
                ct);

    private static async Task<AuthorizeValidationResult> ValidateAuthorizeRequestAsync(
        AuthorizeRequest req,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        MuaraOptions options,
        IReadOnlyList<string> allowedRedirectUriPatterns,
        BoundPortsState boundPorts,
        CancellationToken ct)
    {
        if (!string.Equals(req.ResponseType, "code", StringComparison.Ordinal))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "unsupported_response_type", "Only response_type=code is supported.");
        }

        if (string.IsNullOrWhiteSpace(req.ClientId))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", "Missing client_id.");
        }

        if (string.IsNullOrWhiteSpace(req.RedirectUri))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", "Missing redirect_uri.");
        }

        if (!string.Equals(req.CodeChallengeMethod, "S256", StringComparison.Ordinal))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", "Only code_challenge_method=S256 is supported.");
        }

        if (!TokenCrypto.IsValidPkceCodeChallenge(req.CodeChallenge))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", "Missing or invalid code_challenge.");
        }

        if (!string.IsNullOrWhiteSpace(req.Scope))
        {
            var scopeRaw = req.Scope.Trim();
            if (scopeRaw.Length > MaxDcrScopeLength || ContainsControlChars(scopeRaw))
            {
                return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_scope", "Requested scope is invalid.");
            }

            var scopeTokens = scopeRaw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (scopeTokens.Any(t => !string.Equals(t, ServerConstants.DefaultOAuthScope, StringComparison.Ordinal)))
            {
                return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_scope", "Requested scope is not supported.");
            }
        }

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var client = await db.OAuthClients
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.ClientId == req.ClientId && c.RevokedUtc == null, ct)
            .ConfigureAwait(false);

        if (client is null)
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_client", "Unknown or revoked client_id.");
        }

        if (IsClientExpired(client, DateTimeOffset.UtcNow))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_client", "Client registration has expired.");
        }

        var registeredUris = OAuthClientJsonHelper.DeserializeRedirectUris(client.RedirectUrisJson);
        if (!RedirectUriValidator.IsExactRegisteredRedirectUri(req.RedirectUri, registeredUris))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", "Redirect URI is not registered for this client.");
        }

        if (!RedirectUriValidator.TryValidateRedirectUri(
                req.RedirectUri,
                allowedRedirectUriPatterns,
                out var parsedRedirectUri,
                out var redirectError) ||
            parsedRedirectUri is null)
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", redirectError ?? "Redirect URI is not allowed.");
        }

        var baseUrl = ResolvePublicBaseUrl(options, boundPorts);
        if (!TryResolveResourceProfile(req.Resource, baseUrl, out var profileSlug, out var resourceError))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_target", resourceError ?? "Invalid resource parameter.");
        }

        var profileExists = await db.Profiles
            .AsNoTracking()
            .AnyAsync(p => p.Slug == profileSlug, ct)
            .ConfigureAwait(false);

        if (!profileExists)
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status400BadRequest, "invalid_target", $"Profile '{profileSlug}' was not found.");
        }

        if (!string.IsNullOrEmpty(client.AllowedProfileSlug) &&
            !string.Equals(client.AllowedProfileSlug, profileSlug, StringComparison.Ordinal))
        {
            return AuthorizeValidationResult.Fail(StatusCodes.Status403Forbidden, "access_denied", "Client is not permitted to access this profile.");
        }

        return AuthorizeValidationResult.Ok(client, profileSlug, parsedRedirectUri);
    }

    public static bool TryResolveResourceProfile(
        string? rawResource,
        string publicBaseUrl,
        out string profileSlug,
        out string? error)
    {
        profileSlug = MuaraConstants.DefaultProfileSlug;
        error = null;

        if (string.IsNullOrWhiteSpace(rawResource))
        {
            return true;
        }

        if (!Uri.TryCreate(rawResource.Trim(), UriKind.Absolute, out var resourceUri) ||
            !Uri.TryCreate(publicBaseUrl.Trim().TrimEnd('/'), UriKind.Absolute, out var baseUri))
        {
            error = "Resource must be a valid absolute URI.";
            return false;
        }

        if (!string.IsNullOrEmpty(resourceUri.UserInfo) ||
            !string.IsNullOrEmpty(resourceUri.Fragment) ||
            !string.IsNullOrEmpty(resourceUri.Query))
        {
            error = "Resource URI must not contain userinfo, query, or fragment.";
            return false;
        }

        var resourceOrigin = RedirectUriValidator.TryGetSafeCspOrigin(resourceUri);
        var baseOrigin = RedirectUriValidator.TryGetSafeCspOrigin(baseUri);
        if (resourceOrigin is null || baseOrigin is null ||
            !string.Equals(resourceOrigin, baseOrigin, StringComparison.OrdinalIgnoreCase))
        {
            error = "Resource origin does not match gateway base URL.";
            return false;
        }

        var basePath = baseUri.AbsolutePath.TrimEnd('/');
        var resourcePath = resourceUri.AbsolutePath;
        var expectedMcpPath = $"{basePath}/mcp";

        if (string.Equals(resourcePath, expectedMcpPath, StringComparison.Ordinal))
        {
            profileSlug = MuaraConstants.DefaultProfileSlug;
            return true;
        }

        var prefix = expectedMcpPath + "/";
        if (resourcePath.StartsWith(prefix, StringComparison.Ordinal))
        {
            var segment = resourcePath[prefix.Length..];
            if (!string.IsNullOrEmpty(segment) &&
                !segment.Contains('/', StringComparison.Ordinal) &&
                !string.Equals(segment, ".", StringComparison.Ordinal) &&
                !string.Equals(segment, "..", StringComparison.Ordinal))
            {
                profileSlug = segment;
                return true;
            }
        }

        error = "Resource path must match /mcp or /mcp/{profile}.";
        return false;
    }

    private static ClientCredentialsResult TryExtractClientCredentials(HttpRequest request, IFormCollection form)
    {
        var authValues = request.Headers.Authorization;
        var hasBasic = false;
        string? basicClientId = null;
        string? basicClientSecret = null;

        if (authValues.Count > 1)
        {
            return ClientCredentialsResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", "Duplicate Authorization header.");
        }

        if (authValues.Count == 1)
        {
            var header = authValues[0] ?? string.Empty;
            if (header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            {
                hasBasic = true;
                var encoded = header["Basic ".Length..].Trim();
                try
                {
                    var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(encoded));
                    var sep = decoded.IndexOf(':');
                    if (sep < 0)
                    {
                        return ClientCredentialsResult.Fail(StatusCodes.Status401Unauthorized, "invalid_client", "Malformed Basic credentials.");
                    }

                    basicClientId = Uri.UnescapeDataString(decoded[..sep].Replace("+", "%20", StringComparison.Ordinal));
                    basicClientSecret = Uri.UnescapeDataString(decoded[(sep + 1)..].Replace("+", "%20", StringComparison.Ordinal));
                }
                catch
                {
                    return ClientCredentialsResult.Fail(StatusCodes.Status401Unauthorized, "invalid_client", "Malformed Basic credentials.");
                }
            }
        }

        var hasFormSecret = form.ContainsKey("client_secret");
        if (hasBasic && hasFormSecret)
        {
            return ClientCredentialsResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", "Multiple client authentication methods provided.");
        }

        var formClientId = form["client_id"].ToString();
        var formClientSecret = hasFormSecret ? form["client_secret"].ToString() : null;

        if (hasBasic)
        {
            if (!string.IsNullOrEmpty(formClientId) &&
                !string.Equals(formClientId, basicClientId, StringComparison.Ordinal))
            {
                return ClientCredentialsResult.Fail(StatusCodes.Status400BadRequest, "invalid_request", "Conflicting client_id values.");
            }

            if (string.IsNullOrWhiteSpace(basicClientId))
            {
                return ClientCredentialsResult.Fail(StatusCodes.Status401Unauthorized, "invalid_client", "Missing client_id.");
            }

            return ClientCredentialsResult.Ok(basicClientId, basicClientSecret, ClientAuthSources.Basic);
        }

        if (string.IsNullOrWhiteSpace(formClientId))
        {
            return ClientCredentialsResult.Fail(StatusCodes.Status401Unauthorized, "invalid_client", "Missing client_id.");
        }

        return ClientCredentialsResult.Ok(
            formClientId,
            formClientSecret,
            hasFormSecret ? ClientAuthSources.Post : ClientAuthSources.None);
    }

    private static bool ValidateClientAuthentication(OAuthClientEntity client, ClientCredentialsResult auth)
    {
        if (client.IsDynamic)
        {
            return client.TokenEndpointAuthMethod switch
            {
                "none" => string.Equals(auth.AuthSource, ClientAuthSources.None, StringComparison.Ordinal) &&
                          client.ClientSecretHash is null &&
                          string.IsNullOrEmpty(auth.ClientSecret),
                "client_secret_post" => string.Equals(auth.AuthSource, ClientAuthSources.Post, StringComparison.Ordinal) &&
                                        VerifySecretHash(client.ClientSecretHash, auth.ClientSecret),
                "client_secret_basic" => string.Equals(auth.AuthSource, ClientAuthSources.Basic, StringComparison.Ordinal) &&
                                         VerifySecretHash(client.ClientSecretHash, auth.ClientSecret),
                _ => false
            };
        }

        // Non-dynamic clients (including migrated v1 rows whose column defaulted to 'none')
        // preserve v0.1.0 enforcement strictly based on ClientSecretHash presence.
        if (client.ClientSecretHash is null)
        {
            return string.IsNullOrEmpty(auth.ClientSecret);
        }

        return VerifySecretHash(client.ClientSecretHash, auth.ClientSecret);
    }

    private static bool VerifySecretHash(string? storedHash, string? suppliedSecret)
    {
        if (string.IsNullOrEmpty(storedHash) || string.IsNullOrEmpty(suppliedSecret))
        {
            return false;
        }

        var suppliedHash = TokenCrypto.ComputeSha256Hex(suppliedSecret);
        return TokenCrypto.FixedTimeEquals(suppliedHash, storedHash);
    }

    private static IResult RenderConsentHtml(
        int statusCode,
        HttpContext context,
        string clientName,
        string profileSlug,
        Uri redirectUri,
        AuthorizeRequest req,
        string csrfNonce,
        string? errorMessage)
    {
        var enc = HtmlEncoder.Default;
        var safeRedirectOrigin = RedirectUriValidator.TryGetSafeCspOrigin(redirectUri);

        context.Response.StatusCode = statusCode;
        SetNoStoreHeaders(context.Response);
        context.Response.Headers["Referrer-Policy"] = "same-origin";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["X-Frame-Options"] = "DENY";
        context.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

        var errorHtml = string.IsNullOrEmpty(errorMessage)
            ? string.Empty
            : $"<div class=\"err\" role=\"alert\">{enc.Encode(errorMessage)}</div>";

        var html = $$"""
            <!doctype html>
            <html lang="en">
            <head>
              <meta charset="utf-8" />
              <meta name="viewport" content="width=device-width, initial-scale=1" />
              <title>Authorize Access — Muara</title>
              <style>
                * { box-sizing: border-box; }
                body {
                  margin: 0; min-height: 100vh; display: grid; place-items: center;
                  background: #09090B; color: #F4F4F5;
                  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
                  padding: 16px;
                }
                .card {
                  width: 100%; max-width: 420px; background: #18181B;
                  border: 1px solid #27272A; border-radius: 12px; padding: 24px;
                }
                .brand { color: #38BDF8; font-weight: 600; font-size: 14px; letter-spacing: 0.04em; margin-bottom: 12px; }
                h1 { margin: 0 0 8px; font-size: 20px; font-weight: 600; }
                p { margin: 0 0 16px; font-size: 14px; color: #A1A1AA; line-height: 1.5; }
                .meta {
                  background: #09090B; border: 1px solid #27272A; border-radius: 8px;
                  padding: 12px; font-size: 13px; margin-bottom: 16px;
                }
                .row { display: flex; justify-content: space-between; gap: 12px; padding: 4px 0; }
                .lbl { color: #A1A1AA; }
                .val { color: #F4F4F5; font-family: "JetBrains Mono", ui-monospace, monospace; word-break: break-all; text-align: right; }
                label { display: block; font-size: 13px; color: #D4D4D8; margin-bottom: 6px; }
                input[type="password"] {
                  width: 100%; padding: 10px 12px; border-radius: 8px;
                  border: 1px solid #3F3F46; background: #09090B; color: #F4F4F5;
                  font-size: 14px; margin-bottom: 16px;
                }
                .err {
                  background: rgba(239, 68, 68, 0.14); border: 1px solid #EF4444;
                  color: #FCA5A5; border-radius: 8px; padding: 10px 12px;
                  font-size: 13px; margin-bottom: 16px;
                }
                .actions { display: flex; gap: 10px; }
                button {
                  flex: 1; padding: 10px 14px; border-radius: 8px; font-size: 14px;
                  font-weight: 600; cursor: pointer; border: 1px solid transparent;
                }
                .approve { background: #0EA5E9; color: #09090B; }
                .deny { background: transparent; color: #D4D4D8; border-color: #3F3F46; }
              </style>
            </head>
            <body>
              <main class="card">
                <div class="brand">MUARA</div>
                <h1>Authorize Client Access</h1>
                <p><strong>{{enc.Encode(clientName)}}</strong> is requesting access to your gateway profile.</p>
                <div class="meta">
                  <div class="row"><span class="lbl">Profile</span><span class="val">{{enc.Encode(profileSlug)}}</span></div>
                  <div class="row"><span class="lbl">Redirect</span><span class="val">{{enc.Encode(safeRedirectOrigin ?? "")}}</span></div>
                  <div class="row"><span class="lbl">Scope</span><span class="val">{{enc.Encode(ServerConstants.DefaultOAuthScope)}}</span></div>
                </div>
                {{errorHtml}}
                <form method="post" action="/oauth/authorize" autocomplete="off">
                  <input type="hidden" name="csrf_token" value="{{enc.Encode(csrfNonce)}}" />
                  <input type="hidden" name="response_type" value="{{enc.Encode(req.ResponseType)}}" />
                  <input type="hidden" name="client_id" value="{{enc.Encode(req.ClientId)}}" />
                  <input type="hidden" name="redirect_uri" value="{{enc.Encode(req.RedirectUri)}}" />
                  <input type="hidden" name="scope" value="{{enc.Encode(req.Scope)}}" />
                  <input type="hidden" name="state" value="{{enc.Encode(req.State)}}" />
                  <input type="hidden" name="code_challenge" value="{{enc.Encode(req.CodeChallenge)}}" />
                  <input type="hidden" name="code_challenge_method" value="{{enc.Encode(req.CodeChallengeMethod)}}" />
                  <input type="hidden" name="resource" value="{{enc.Encode(req.Resource)}}" />
                  <label for="passphrase">Owner Passphrase</label>
                  <input id="passphrase" name="passphrase" type="password" autofocus />
                  <div class="actions">
                    <button class="deny" type="submit" name="action" value="deny">Deny</button>
                    <button class="approve" type="submit" name="action" value="approve">Approve</button>
                  </div>
                </form>
              </main>
            </body>
            </html>
            """;

        return Results.Content(html, "text/html; charset=utf-8", statusCode: statusCode);
    }

    private static IResult RenderRedirectTrampolineHtml(
        HttpContext context,
        string targetUrl,
        string clientName)
    {
        var enc = HtmlEncoder.Default;
        var encUrl = enc.Encode(targetUrl);

        context.Response.StatusCode = StatusCodes.Status200OK;
        SetNoStoreHeaders(context.Response);
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["X-Frame-Options"] = "DENY";
        context.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

        var html = $$"""
            <!doctype html>
            <html lang="en">
            <head>
              <meta charset="utf-8" />
              <meta name="viewport" content="width=device-width, initial-scale=1" />
              <meta http-equiv="Refresh" content="0; URL={{encUrl}}" />
              <title>Redirecting — Muara</title>
              <style>
                * { box-sizing: border-box; }
                body {
                  margin: 0; min-height: 100vh; display: grid; place-items: center;
                  background: #09090B; color: #F4F4F5;
                  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
                  padding: 16px;
                }
                .card {
                  width: 100%; max-width: 420px; background: #18181B;
                  border: 1px solid #27272A; border-radius: 12px; padding: 24px;
                }
                .brand { color: #38BDF8; font-weight: 600; font-size: 14px; letter-spacing: 0.04em; margin-bottom: 12px; }
                h1 { margin: 0 0 8px; font-size: 20px; font-weight: 600; }
                p { margin: 0 0 18px; font-size: 14px; color: #A1A1AA; line-height: 1.5; }
                .continue {
                  display: inline-block; padding: 10px 16px; border-radius: 8px;
                  background: #0EA5E9; color: #09090B; text-decoration: none;
                  font-size: 14px; font-weight: 600;
                }
              </style>
            </head>
            <body>
              <main class="card">
                <div class="brand">MUARA</div>
                <h1>Redirecting</h1>
                <p>Returning to <strong>{{enc.Encode(clientName)}}</strong>. If you are not redirected automatically, continue below.</p>
                <a class="continue" href="{{encUrl}}" rel="noreferrer">Continue</a>
              </main>
            </body>
            </html>
            """;

        return Results.Content(html, "text/html; charset=utf-8", statusCode: StatusCodes.Status200OK);
    }

    private static bool IsAllowedConsentOrigin(
        HttpRequest request,
        MuaraOptions options,
        BoundPortsState boundPorts)
    {
        var originValues = request.Headers.Origin;
        if (originValues.Count == 0)
        {
            return true;
        }

        if (!DualPortIsolationMiddleware.TryParseRequestHost(request.Headers.Host, out var host, out var port))
        {
            return false;
        }

        List<string> allowedOrigins = [];
        if (!string.IsNullOrWhiteSpace(options.Host.PublicBaseUrl))
        {
            allowedOrigins.Add(ResolvePublicBaseUrl(options, boundPorts));
        }

        return DualPortIsolationMiddleware.IsAllowedOrigin(request, host, port, allowedOrigins);
    }

    private static CookieOptions BuildOAuthCsrfCookieOptions(HttpContext context) => new()
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        Secure = context.Request.IsHttps,
        Path = "/oauth/authorize",
        IsEssential = true
    };

    private static void ClearOAuthCsrfCookie(HttpContext context) =>
        context.Response.Cookies.Delete(ServerConstants.OAuthCsrfCookieName, BuildOAuthCsrfCookieOptions(context));

    private static void SetNoStoreHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.Pragma = "no-cache";
    }

    private static IResult OAuthError(int statusCode, string error, string description) =>
        Results.Json(new { error, error_description = description }, statusCode: statusCode);

    private sealed record AuthorizeRequest(
        string ResponseType,
        string ClientId,
        string RedirectUri,
        string Scope,
        string State,
        string CodeChallenge,
        string CodeChallengeMethod,
        string Resource);

    private sealed record AuthorizeValidationResult(
        bool Success,
        int StatusCode,
        string? ErrorCode,
        string? ErrorDescription,
        OAuthClientEntity? Client,
        string? ProfileSlug,
        Uri? ParsedRedirectUri)
    {
        public static AuthorizeValidationResult Ok(OAuthClientEntity client, string profileSlug, Uri parsedRedirectUri) =>
            new(true, StatusCodes.Status200OK, null, null, client, profileSlug, parsedRedirectUri);

        public static AuthorizeValidationResult Fail(int statusCode, string errorCode, string description) =>
            new(false, statusCode, errorCode, description, null, null, null);
    }

    private static class ClientAuthSources
    {
        public const string None = "none";
        public const string Basic = "client_secret_basic";
        public const string Post = "client_secret_post";
    }

    private sealed record DcrParseResult(
        bool Success,
        string? ErrorCode,
        string? ErrorDescription,
        string? ClientName,
        IReadOnlyList<string>? RedirectUris,
        string? TokenEndpointAuthMethod,
        IReadOnlyList<string>? GrantTypes,
        IReadOnlyList<string>? ResponseTypes)
    {
        public static DcrParseResult Ok(
            string clientName,
            IReadOnlyList<string> redirectUris,
            string tokenEndpointAuthMethod,
            IReadOnlyList<string> grantTypes,
            IReadOnlyList<string> responseTypes) =>
            new(true, null, null, clientName, redirectUris, tokenEndpointAuthMethod, grantTypes, responseTypes);

        public static DcrParseResult Fail(string errorCode, string errorDescription) =>
            new(false, errorCode, errorDescription, null, null, null, null, null);
    }

    private sealed record ClientCredentialsResult(
        bool Success,
        int StatusCode,
        string? ErrorCode,
        string? ErrorDescription,
        string? ClientId,
        string? ClientSecret,
        string AuthSource)
    {
        public static ClientCredentialsResult Ok(string clientId, string? clientSecret, string authSource) =>
            new(true, StatusCodes.Status200OK, null, null, clientId, clientSecret, authSource);

        public static ClientCredentialsResult Fail(int statusCode, string errorCode, string description) =>
            new(false, statusCode, errorCode, description, null, null, ClientAuthSources.None);
    }
}
