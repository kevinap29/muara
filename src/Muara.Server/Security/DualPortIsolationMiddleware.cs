using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;
using Muara.Core.Common;

namespace Muara.Server.Security;

/// <summary>
/// Tracks actual bound Kestrel ports (updated right after <c>app.StartAsync()</c> when port <c>0</c> is used in tests).
/// </summary>
public sealed class BoundPortsState
{
    public string BootId { get; } = Guid.NewGuid().ToString("N");
    public int PublicPort { get; set; }
    public int AdminPort { get; set; }
    public DateTimeOffset StartedUtc { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Enforces hard dual-port isolation:
/// <list type="bullet">
/// <item>Public port: explicit route allowlist only; everything else returns hard <c>404</c>.</item>
/// <item>Admin port: hard <c>404</c> on <c>/mcp</c>, <c>/oauth</c>, <c>/.well-known</c>; strict <c>Host</c> allowlist;
/// <c>Sec-Fetch-Site</c> and <c>Origin</c> checks on mutating requests.</item>
/// </list>
/// </summary>
public sealed class DualPortIsolationMiddleware(
    RequestDelegate next,
    BoundPortsState boundPorts,
    IOptions<MuaraOptions> options)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var localPort = context.Connection.LocalPort;
        var path = context.Request.Path.Value ?? "/";
        var rawTargetPath = ExtractRawTargetPath(context.Features.Get<IHttpRequestFeature>()?.RawTarget);

        if (ContainsInvalidPathChars(path) ||
            HasEncodedPathSeparator(path) ||
            (rawTargetPath is not null && (ContainsInvalidPathChars(rawTargetPath) || HasEncodedPathSeparator(rawTargetPath))))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        if (localPort == boundPorts.PublicPort && boundPorts.PublicPort > 0)
        {
            if (!IsAllowedPublicPath(path))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            await next(context).ConfigureAwait(false);
            return;
        }

        if (localPort == boundPorts.AdminPort && boundPorts.AdminPort > 0)
        {
            ApplyAdminBaselineHeaders(context.Response);

            if (IsPublicOnlyPathOnAdminPort(path))
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            var hostOptions = options.Value.Host;
            if (!TryParseRequestHost(context.Request.Headers.Host, out var requestHost, out var requestPort))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }

            if (!IsAllowedAdminHost(requestHost, hostOptions.AllowedAdminHosts))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }

            if (IsMutatingMethod(context.Request.Method))
            {
                if (!IsAllowedSecFetchSite(context.Request.Headers["Sec-Fetch-Site"]))
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return;
                }

                if (!IsAllowedOrigin(context.Request, requestHost, requestPort, options.Value.Auth.AllowedOrigins))
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return;
                }
            }

            await next(context).ConfigureAwait(false);
            return;
        }

        // Unrecognized listener port -> fail-closed 404.
        context.Response.StatusCode = StatusCodes.Status404NotFound;
    }

    public static bool IsAllowedPublicPath(string path)
    {
        if (string.IsNullOrEmpty(path) || !path.StartsWith('/') || ContainsInvalidPathChars(path))
        {
            return false;
        }

        if (HasDotDotSegment(path))
        {
            return false;
        }

        if (string.Equals(path, "/healthz", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, "/.well-known/oauth-protected-resource", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, "/.well-known/oauth-protected-resource/mcp", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, "/.well-known/oauth-authorization-server", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, "/oauth/authorize", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, "/oauth/token", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, "/oauth/revoke", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, "/oauth/register", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(path, "/mcp", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        const string mcpPrefix = "/mcp/";
        if (path.StartsWith(mcpPrefix, StringComparison.OrdinalIgnoreCase))
        {
            var profileSegment = path[mcpPrefix.Length..];
            return IsSinglePathSegment(profileSegment);
        }

        const string prmMcpPrefix = "/.well-known/oauth-protected-resource/mcp/";
        if (path.StartsWith(prmMcpPrefix, StringComparison.OrdinalIgnoreCase))
        {
            var profileSegment = path[prmMcpPrefix.Length..];
            return IsSinglePathSegment(profileSegment);
        }

        return false;
    }

    public static bool IsPublicOnlyPathOnAdminPort(string path) =>
        MatchesPrefixBoundary(path, "/mcp") ||
        MatchesPrefixBoundary(path, "/oauth") ||
        MatchesPrefixBoundary(path, "/.well-known");

    public static bool TryParseRequestHost(
        Microsoft.Extensions.Primitives.StringValues hostValues,
        out string normalizedHost,
        out int? explicitPort)
    {
        normalizedHost = string.Empty;
        explicitPort = null;

        if (hostValues.Count != 1)
        {
            return false;
        }

        var raw = hostValues[0]?.Trim();
        if (string.IsNullOrEmpty(raw))
        {
            return false;
        }

        foreach (var ch in raw)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || ch == '@' || ch == '/' || ch == '\\' || ch == '?' || ch == '#')
            {
                return false;
            }
        }

        if (raw.StartsWith('['))
        {
            var closeIdx = raw.IndexOf(']');
            if (closeIdx <= 1)
            {
                return false;
            }

            var ipv6Literal = raw[1..closeIdx];
            if (!IPAddress.TryParse(ipv6Literal, out var parsedIpv6) ||
                parsedIpv6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                return false;
            }

            if (closeIdx < raw.Length - 1)
            {
                if (raw[closeIdx + 1] != ':')
                {
                    return false;
                }

                var portStr = raw[(closeIdx + 2)..];
                if (!int.TryParse(portStr, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort) ||
                    parsedPort is < 1 or > 65535)
                {
                    return false;
                }

                explicitPort = parsedPort;
            }

            normalizedHost = parsedIpv6.ToString().ToLowerInvariant();
            return true;
        }

        var colonIdx = raw.IndexOf(':');
        string hostPart;
        if (colonIdx >= 0)
        {
            // Multiple colons outside brackets are invalid.
            if (raw.LastIndexOf(':') != colonIdx)
            {
                return false;
            }

            hostPart = raw[..colonIdx];
            var portStr = raw[(colonIdx + 1)..];
            if (!int.TryParse(portStr, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort) ||
                parsedPort is < 1 or > 65535)
            {
                return false;
            }

            explicitPort = parsedPort;
        }
        else
        {
            hostPart = raw;
        }

        hostPart = hostPart.TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(hostPart))
        {
            return false;
        }

        normalizedHost = hostPart;
        return true;
    }

    public static bool IsAllowedAdminHost(string normalizedHost, IReadOnlyList<string> allowedHosts)
    {
        if (string.IsNullOrEmpty(normalizedHost) || allowedHosts is null || allowedHosts.Count == 0)
        {
            return false;
        }

        foreach (var entry in allowedHosts)
        {
            if (string.IsNullOrWhiteSpace(entry))
            {
                continue;
            }

            var allowed = entry.Trim();
            if (allowed.StartsWith('[') && allowed.EndsWith(']') && allowed.Length > 2)
            {
                allowed = allowed[1..^1];
            }

            allowed = allowed.TrimEnd('.').ToLowerInvariant();
            if (string.Equals(normalizedHost, allowed, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (IPAddress.TryParse(normalizedHost, out var reqIp) &&
                IPAddress.TryParse(allowed, out var allowedIp) &&
                Equals(ClientIpResolver.Normalize(reqIp), ClientIpResolver.Normalize(allowedIp)))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsAllowedSecFetchSite(Microsoft.Extensions.Primitives.StringValues headerValues)
    {
        if (headerValues.Count == 0)
        {
            return true;
        }

        if (headerValues.Count != 1)
        {
            return false;
        }

        var value = headerValues[0]?.Trim();
        return string.Equals(value, "same-origin", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(value, "none", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsAllowedOrigin(
        HttpRequest request,
        string requestHost,
        int? requestPort,
        IReadOnlyList<string> allowedOrigins)
    {
        var originValues = request.Headers.Origin;
        if (originValues.Count == 0)
        {
            return true;
        }

        if (originValues.Count != 1)
        {
            return false;
        }

        var rawOrigin = originValues[0]?.Trim();
        if (string.IsNullOrEmpty(rawOrigin) ||
            string.Equals(rawOrigin, "null", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!Uri.TryCreate(rawOrigin, UriKind.Absolute, out var originUri))
        {
            return false;
        }

        var normalizedOrigin = RedirectUriValidator.TryGetSafeCspOrigin(originUri);
        if (normalizedOrigin is null)
        {
            return false;
        }

        var requestScheme = request.Scheme.ToLowerInvariant();
        var effectiveReqPort = requestPort ?? (requestScheme == Uri.UriSchemeHttps ? 443 : 80);
        var formattedReqHost = requestHost.Contains(':', StringComparison.Ordinal) ? $"[{requestHost}]" : requestHost;
        var isDefaultPort = (requestScheme == Uri.UriSchemeHttps && effectiveReqPort == 443) ||
                            (requestScheme == Uri.UriSchemeHttp && effectiveReqPort == 80);
        var expectedSameOrigin = isDefaultPort
            ? $"{requestScheme}://{formattedReqHost}"
            : string.Create(CultureInfo.InvariantCulture, $"{requestScheme}://{formattedReqHost}:{effectiveReqPort}");

        if (string.Equals(normalizedOrigin, expectedSameOrigin, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var allowed in allowedOrigins)
        {
            if (Uri.TryCreate(allowed, UriKind.Absolute, out var allowedUri))
            {
                var normalizedAllowed = RedirectUriValidator.TryGetSafeCspOrigin(allowedUri);
                if (normalizedAllowed is not null &&
                    string.Equals(normalizedOrigin, normalizedAllowed, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsMutatingMethod(string method) =>
        HttpMethods.IsPost(method) ||
        HttpMethods.IsPut(method) ||
        HttpMethods.IsPatch(method) ||
        HttpMethods.IsDelete(method);

    private static void ApplyAdminBaselineHeaders(HttpResponse response)
    {
        response.Headers.TryAdd("X-Content-Type-Options", "nosniff");
        response.Headers.TryAdd("X-Frame-Options", "DENY");
        response.Headers.TryAdd("Referrer-Policy", "same-origin");
    }

    private static bool MatchesPrefixBoundary(string path, string prefix)
    {
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return path.Length == prefix.Length || path[prefix.Length] == '/';
    }

    private static bool IsSinglePathSegment(string segment) =>
        !string.IsNullOrEmpty(segment) &&
        !segment.Contains('/', StringComparison.Ordinal) &&
        !string.Equals(segment, ".", StringComparison.Ordinal) &&
        !string.Equals(segment, "..", StringComparison.Ordinal);

    private static bool HasDotDotSegment(string path)
    {
        foreach (var segment in path.Split('/'))
        {
            if (string.Equals(segment, "..", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsInvalidPathChars(string path)
    {
        foreach (var ch in path)
        {
            if (ch == '\\' || ch == '\0' || char.IsControl(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static string? ExtractRawTargetPath(string? rawTarget)
    {
        if (string.IsNullOrEmpty(rawTarget))
        {
            return null;
        }

        var queryIdx = rawTarget.IndexOf('?');
        return queryIdx >= 0 ? rawTarget[..queryIdx] : rawTarget;
    }

    private static bool HasEncodedPathSeparator(string path) =>
        path.Contains("%2f", StringComparison.OrdinalIgnoreCase) ||
        path.Contains("%5c", StringComparison.OrdinalIgnoreCase);
}
