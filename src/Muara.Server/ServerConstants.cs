using System.Text.RegularExpressions;

namespace Muara.Server;

public static partial class ServerConstants
{
    public const string AdminSessionCookieName = "muara_admin_session";
    public const string OAuthCsrfCookieName = "muara_oauth_csrf";
    public const string CsrfHeaderName = "X-Muara-CSRF";
    public const string McpSessionIdHeaderName = "Mcp-Session-Id";
    public const string CfConnectingIpHeaderName = "CF-Connecting-IP";

    public const string ProfileSlugItemKey = "muara.profile_slug";
    public const string AdminSessionItemKey = "muara.admin_session";
    public const string AuthContextItemKey = "muara.auth_context";
    public const string DirectPeerRemoteIpItemKey = "muara.direct_peer_ip";
    public const string DirectPeerIsLoopbackItemKey = "muara.direct_peer_loopback";

    public const string OAuthCodePrefix = "mur_code_";
    public const string AdminSessionPrefix = "mur_sess_";
    public const string DefaultOAuthClientName = "Default Local Client";
    public const string DefaultOAuthScope = "mcp:tools";

    public const int AuthCodeTtlSeconds = 120;
    public const int MaxRequestBodyBytes = 1024 * 1024;
    public const int MaxRateLimiterBuckets = 10_000;
    public const int RateLimitWindowSeconds = 60;
    public const int MaxSseTotalClients = 32;
    public const int MaxSseClientsPerSession = 8;
    public const int PatLastUsedThrottleSeconds = 60;
    public const int TokenPrefixLength = 14;
    public const int AuditSummaryMaxLength = 1024;
    public const int MaxToolSchemaBytes = 16 * 1024;
    public const int MinHealthProbeIntervalSeconds = 5;
    public const int SystemRestartCooldownSeconds = 10;
    public const int SystemRestartFlushDelayMs = 250;
    public const int SystemRestartBindMaxRetries = 5;
    public const int SystemRestartBindRetryDelayMs = 250;
    public const int HostShutdownTimeoutSeconds = 8;
    public const int PublicMcpSseHeartbeatSeconds = 20;
    public const int PublicMcpGetRateLimitPerMinute = 60;
    public const int SseStoreMaxStreams = 128;
    public const int SseStoreMaxEventsPerStream = 64;
    public const int SseStoreMaxBytesPerEvent = 64 * 1024;
    public const int SseStoreEventTtlMinutes = 15;
    public const string SystemRestartToolName = "system.restart";
    public static readonly TimeSpan DefaultSessionIdleTimeout = TimeSpan.FromMinutes(30);
    public const int DefaultMaxIdleSessionCount = 200;

    public static readonly IReadOnlySet<string> ReservedProfileSlugs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "sse",
        "message"
    };

    [GeneratedRegex(@"^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    public static partial Regex SafeProfileSlugRegex();

    public static bool IsSafeProfileSlug(string? slug) =>
        !string.IsNullOrEmpty(slug) && SafeProfileSlugRegex().IsMatch(slug);

    public static bool IsReservedProfileSlug(string? slug) =>
        !string.IsNullOrWhiteSpace(slug) && ReservedProfileSlugs.Contains(slug.Trim());

    public static class ErrorCodes
    {
        public const string Unauthorized = "UNAUTHORIZED";
        public const string Forbidden = "FORBIDDEN";
        public const string RateLimited = "RATE_LIMITED";
        public const string CsrfInvalid = "CSRF_INVALID";
        public const string InternalError = "INTERNAL_ERROR";
    }

    public static class ActorTypes
    {
        public const string Pat = "pat";
        public const string OAuth = "oauth";
        public const string Admin = "admin";
        public const string Anonymous = "anonymous";
        public const string StdioLocal = "stdio_local";
    }

    public static class Decisions
    {
        public const string Allow = "allow";
        public const string Deny = "deny";
        public const string Error = "error";
    }

    public static class TokenTypes
    {
        public const string Access = "access";
        public const string Refresh = "refresh";
    }
}
