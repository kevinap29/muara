namespace Muara.Core.Common;

public sealed class MuaraOptions
{
    public const string SectionName = "Muara";

    public string DataDirectory { get; set; } = "data";
    public HostOptions Host { get; set; } = new();
    public SecurityOptions Security { get; set; } = new();
    public ProxyOptions Proxy { get; set; } = new();
    public AuthOptions Auth { get; set; } = new();

    public static string ResolveDataDirectory(string? configuredPath) =>
        Path.GetFullPath(string.IsNullOrWhiteSpace(configuredPath) ? "data" : configuredPath.Trim());
}

public sealed class HostOptions
{
    public string PublicBindAddress { get; set; } = "127.0.0.1";
    public int PublicPort { get; set; } = MuaraConstants.DefaultPublicPort;
    public string AdminBindAddress { get; set; } = "127.0.0.1";
    public int AdminPort { get; set; } = MuaraConstants.DefaultAdminPort;
    public string? PublicBaseUrl { get; set; }
    public bool TrustProxyHeaders { get; set; }
    public bool TrustCloudflareHeaders { get; set; }
    public List<string> AllowedAdminHosts { get; set; } =
    [
        "127.0.0.1",
        "localhost",
        "[::1]"
    ];
    public List<string> TrustedProxyNetworks { get; set; } = [];
}

public sealed class SecurityOptions
{
    public string? MasterKey { get; set; }
    public string? OwnerPassphraseHash { get; set; }
    public bool AllowPrivateNetworkUpstreams { get; set; }
    public bool AllowStdioUpstreams { get; set; }
    public List<string> AllowedStdioCommands { get; set; } = [];
    public List<string> AllowedStdioWorkingDirs { get; set; } = [];
    public bool AllowLivePayloadCapture { get; set; } = true;
}

public sealed class ProxyOptions
{
    public int HealthProbeIntervalSeconds { get; set; } = 30;
    public int CircuitBreakerFailureThreshold { get; set; } = 2;
    public int CircuitBreakerCooldownSeconds { get; set; } = 15;
    public int StdioShutdownTimeoutSeconds { get; set; } = MuaraConstants.DefaultStdioShutdownTimeoutSec;
    public int SessionIdleMinutes { get; set; } = MuaraConstants.DefaultSessionIdleMinutes;
    public int MaxIdleSessionCount { get; set; } = MuaraConstants.DefaultMaxIdleSessionCount;
    public string ClientName { get; set; } = MuaraConstants.ProductName;
}

public sealed class AuthOptions
{
    public List<string> AllowedRedirectUriPatterns { get; set; } =
    [
        "https://oauth-redirect.googleusercontent.com/r/*",
        "https://oauth-redirect.googleusercontent.com/a/*",
        "https://*.google.com/*",
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "https://chatgpt.com/connector/oauth/*",
        "http://127.0.0.1:*/*",
        "http://localhost:*/*",
        "http://[::1]:*/*"
    ];

    public List<string> AllowedOrigins { get; set; } = [];
    public int AccessTokenTtlMinutes { get; set; } = 60;
    public int RefreshTokenTtlDays { get; set; } = 30;
    public int AdminSessionTtlHours { get; set; } = 12;
    public int ConsentMaxFailures { get; set; } = 20;
    public bool EnableDynamicClientRegistration { get; set; }
    public int MaxDynamicOAuthClients { get; set; } = 100;
    public int DynamicClientTtlDays { get; set; } = 30;
    public int DcrRateLimitPerMinute { get; set; } = 5;
}
