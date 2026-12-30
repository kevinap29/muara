using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace Muara.Server.Security;

/// <summary>
/// Validates OAuth <c>redirect_uri</c> values against configured allowlist patterns and provides
/// CSP-safe origin serialization for <c>form-action</c>.
/// </summary>
public static partial class RedirectUriValidator
{
    private const int MaxUriLength = 2048;
    private const int RegexTimeoutMs = 500;

    [GeneratedRegex(@"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$", RegexOptions.CultureInvariant)]
    private static partial Regex DomainLabelChainRegex();

    [GeneratedRegex(@"^https?://[A-Za-z0-9.\-:\[\]]+$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeCspOriginRegex();

    public static bool TryValidateRedirectUri(
        string? rawUri,
        IReadOnlyList<string> allowedPatterns,
        out Uri? parsedUri,
        out string? error)
    {
        parsedUri = null;
        error = null;

        if (string.IsNullOrWhiteSpace(rawUri) || rawUri.Length > MaxUriLength)
        {
            error = "Redirect URI is missing or exceeds maximum length.";
            return false;
        }

        if (ContainsControlCharsOrBackslash(rawUri))
        {
            error = "Redirect URI contains invalid characters.";
            return false;
        }

        if (rawUri.Contains('#', StringComparison.Ordinal))
        {
            error = "Redirect URI must not contain a fragment.";
            return false;
        }

        if (!Uri.TryCreate(rawUri, UriKind.Absolute, out var uri))
        {
            error = "Redirect URI must be an absolute URI.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            error = "Redirect URI must not contain userinfo.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.Fragment))
        {
            error = "Redirect URI must not contain a fragment.";
            return false;
        }

        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);

        if (!isHttps && !(isHttp && IsLoopbackHost(uri.IdnHost)))
        {
            error = "Redirect URI must use https (or http on loopback only).";
            return false;
        }

        var rawPath = ExtractRawPath(rawUri);
        if (HasEncodedPathSeparator(rawPath))
        {
            error = "Redirect URI path must not contain encoded path separators.";
            return false;
        }

        if (allowedPatterns is null || allowedPatterns.Count == 0)
        {
            error = "No redirect URI patterns are allowed.";
            return false;
        }

        foreach (var pattern in allowedPatterns)
        {
            if (MatchesPattern(uri, pattern))
            {
                parsedUri = uri;
                return true;
            }
        }

        error = "Redirect URI is not permitted by allowlist patterns.";
        return false;
    }

    public static bool IsExactRegisteredRedirectUri(string rawCandidate, IReadOnlyList<string> registeredUris)
    {
        if (string.IsNullOrWhiteSpace(rawCandidate) || registeredUris is null || registeredUris.Count == 0)
        {
            return false;
        }

        foreach (var registered in registeredUris)
        {
            if (string.Equals(rawCandidate, registered, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static bool MatchesPattern(Uri candidate, string rawPattern)
    {
        if (candidate is null || string.IsNullOrWhiteSpace(rawPattern))
        {
            return false;
        }

        var pattern = rawPattern.Trim();
        if (ContainsControlCharsOrBackslash(pattern))
        {
            return false;
        }

        var schemeSep = pattern.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep <= 0)
        {
            return false;
        }

        var patternScheme = pattern[..schemeSep];
        if (!string.Equals(candidate.Scheme, patternScheme, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.Equals(patternScheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(patternScheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var remainder = pattern[(schemeSep + 3)..];
        var slashIdx = remainder.IndexOf('/');
        var authority = slashIdx >= 0 ? remainder[..slashIdx] : remainder;
        var pathPattern = slashIdx >= 0 ? remainder[slashIdx..] : "/";

        if (string.IsNullOrEmpty(authority) ||
            authority.Contains('@', StringComparison.Ordinal) ||
            authority.Contains('?', StringComparison.Ordinal) ||
            authority.Contains('#', StringComparison.Ordinal) ||
            pathPattern.Contains('?', StringComparison.Ordinal) ||
            pathPattern.Contains('#', StringComparison.Ordinal))
        {
            return false;
        }

        if (!TryParsePatternAuthority(authority, out var hostPattern, out var portPattern))
        {
            return false;
        }

        if (!MatchesHostPattern(candidate.IdnHost, hostPattern))
        {
            return false;
        }

        if (!MatchesPortPattern(candidate.Scheme, candidate.Port, portPattern))
        {
            return false;
        }

        return MatchesPathPattern(candidate.AbsolutePath, pathPattern);
    }

    public static bool IsSafeCspOrigin(Uri? uri) =>
        TryGetSafeCspOrigin(uri) is not null;

    public static string? TryGetSafeCspOrigin(Uri? uri)
    {
        if (uri is null || !uri.IsAbsoluteUri)
        {
            return null;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
        {
            return null;
        }

        var scheme = uri.Scheme.ToLowerInvariant();
        var host = uri.IdnHost.TrimEnd('.');
        if (string.IsNullOrEmpty(host))
        {
            return null;
        }

        var formattedHost = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
        var isDefaultPort = (scheme == Uri.UriSchemeHttps && uri.Port == 443) ||
                            (scheme == Uri.UriSchemeHttp && uri.Port == 80);

        var origin = isDefaultPort
            ? $"{scheme}://{formattedHost}"
            : string.Create(CultureInfo.InvariantCulture, $"{scheme}://{formattedHost}:{uri.Port}");

        return SafeCspOriginRegex().IsMatch(origin) ? origin : null;
    }

    public static bool IsLoopbackHost(string? idnHost)
    {
        var normalized = NormalizeHost(idnHost);
        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        if (string.Equals(normalized, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(normalized, out var ip) && ClientIpResolver.IsLoopback(ip);
    }

    private static bool TryParsePatternAuthority(string authority, out string hostPattern, out string portPattern)
    {
        hostPattern = string.Empty;
        portPattern = string.Empty;

        if (authority.StartsWith('['))
        {
            var closeIdx = authority.IndexOf(']');
            if (closeIdx <= 1)
            {
                return false;
            }

            hostPattern = authority[..(closeIdx + 1)];
            if (closeIdx == authority.Length - 1)
            {
                return true;
            }

            if (authority[closeIdx + 1] != ':')
            {
                return false;
            }

            portPattern = authority[(closeIdx + 2)..];
            return !string.IsNullOrEmpty(portPattern);
        }

        var colonIdx = authority.LastIndexOf(':');
        if (colonIdx < 0)
        {
            hostPattern = authority;
            return !string.IsNullOrEmpty(hostPattern);
        }

        // Unbracketed IPv6 literal is rejected.
        if (authority.IndexOf(':') != colonIdx)
        {
            return false;
        }

        hostPattern = authority[..colonIdx];
        portPattern = authority[(colonIdx + 1)..];
        return !string.IsNullOrEmpty(hostPattern) && !string.IsNullOrEmpty(portPattern);
    }

    private static bool MatchesHostPattern(string candidateIdnHost, string rawHostPattern)
    {
        var candidateHost = NormalizeHost(candidateIdnHost);
        var hostPattern = NormalizeHost(rawHostPattern);

        if (string.IsNullOrEmpty(candidateHost) || string.IsNullOrEmpty(hostPattern))
        {
            return false;
        }

        if (hostPattern.StartsWith("*.", StringComparison.Ordinal))
        {
            var suffix = hostPattern[1..]; // e.g. ".google.com"
            if (suffix.Length <= 2 ||
                suffix.Contains('*', StringComparison.Ordinal) ||
                !suffix.StartsWith('.') ||
                !DomainLabelChainRegex().IsMatch(suffix[1..]))
            {
                return false;
            }

            if (!candidateHost.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            var subdomain = candidateHost[..^suffix.Length];
            return subdomain.Length > 0 && DomainLabelChainRegex().IsMatch(subdomain);
        }

        if (hostPattern.Contains('*', StringComparison.Ordinal))
        {
            return false;
        }

        if (string.Equals(candidateHost, hostPattern, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Canonical IP equality (e.g. ::1 vs 0:0:0:0:0:0:0:1).
        if (IPAddress.TryParse(candidateHost, out var candidateIp) &&
            IPAddress.TryParse(hostPattern, out var patternIp))
        {
            return Equals(ClientIpResolver.Normalize(candidateIp), ClientIpResolver.Normalize(patternIp));
        }

        return false;
    }

    private static bool MatchesPortPattern(string candidateScheme, int candidatePort, string portPattern)
    {
        if (candidatePort is < 1 or > 65535)
        {
            return false;
        }

        if (string.Equals(portPattern, "*", StringComparison.Ordinal))
        {
            return true;
        }

        if (string.IsNullOrEmpty(portPattern))
        {
            var defaultPort = string.Equals(candidateScheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                ? 443
                : 80;
            return candidatePort == defaultPort;
        }

        return int.TryParse(portPattern, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort) &&
               parsedPort is >= 1 and <= 65535 &&
               candidatePort == parsedPort;
    }

    private static bool MatchesPathPattern(string normalizedAbsolutePath, string pathPattern)
    {
        var path = string.IsNullOrEmpty(normalizedAbsolutePath) ? "/" : normalizedAbsolutePath;
        if (!pathPattern.Contains('*', StringComparison.Ordinal))
        {
            return string.Equals(path, pathPattern, StringComparison.Ordinal);
        }

        // Collapse consecutive '*' wildcards to prevent regex backtracking on untrusted patterns.
        var collapsed = Regex.Replace(
            pathPattern,
            @"\*{2,}",
            "*",
            RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(RegexTimeoutMs));
        var escaped = Regex.Escape(collapsed).Replace(@"\*", ".*", StringComparison.Ordinal);
        try
        {
            return Regex.IsMatch(
                path,
                $"^{escaped}$",
                RegexOptions.CultureInvariant,
                TimeSpan.FromMilliseconds(RegexTimeoutMs));
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static string NormalizeHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return string.Empty;
        }

        var trimmed = host.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length > 2)
        {
            trimmed = trimmed[1..^1];
        }

        return trimmed.TrimEnd('.').ToLowerInvariant();
    }

    private static bool ContainsControlCharsOrBackslash(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch) || ch == '\\')
            {
                return true;
            }
        }

        return false;
    }

    private static string ExtractRawPath(string rawUri)
    {
        var schemeSep = rawUri.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep < 0)
        {
            return string.Empty;
        }

        var afterScheme = rawUri[(schemeSep + 3)..];
        var pathStart = afterScheme.IndexOf('/');
        if (pathStart < 0)
        {
            return "/";
        }

        var path = afterScheme[pathStart..];
        var queryStart = path.IndexOf('?');
        return queryStart >= 0 ? path[..queryStart] : path;
    }

    private static bool HasEncodedPathSeparator(string rawPath) =>
        rawPath.Contains("%2f", StringComparison.OrdinalIgnoreCase) ||
        rawPath.Contains("%5c", StringComparison.OrdinalIgnoreCase);
}
