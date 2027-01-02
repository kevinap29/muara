namespace Muara.Core.Common;

public static class MuaraConstants
{
    public const string ProductName = "Muara";
    public const string DefaultProfileId = "prof_default";
    public const string DefaultProfileSlug = "default";
    public const string DefaultDatabaseFileName = "muara.db";
    public const string DefaultMasterKeyFileName = "master.key";

    public const int DefaultPublicPort = 8200;
    public const int DefaultAdminPort = 8201;
    public const int DefaultDiscoveryTimeoutSec = 5;
    public const int DefaultCallTimeoutSec = 60;
    public const int MaxDiscoveryTimeoutSec = 60;
    public const int MaxCallTimeoutSec = 600;
    public const int DefaultStdioShutdownTimeoutSec = 5;
    public const int MaxStdioShutdownTimeoutSec = 60;
    public const int DefaultSessionIdleMinutes = 30;
    public const int DefaultMaxIdleSessionCount = 200;
    public const int MaxStdioArgs = 64;
    public const int MaxStdioArgLength = 1024;
    public const int MaxStdioEnvVars = 64;
    public const int MaxStdioStderrLines = 64;
    public const int MaxStdioStderrLineBytes = 256;

    public static class TransportTypes
    {
        public const string StreamableHttp = "streamable_http";
        public const string Stdio = "stdio";

        public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
        {
            StreamableHttp,
            Stdio
        };
    }

    public static class AuthTypes
    {
        public const string None = "none";
        public const string Bearer = "bearer";
        public const string CustomHeader = "custom_header";

        public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
        {
            None,
            Bearer,
            CustomHeader
        };
    }

    public static class ToolPrefixModes
    {
        public const string None = "none";
        public const string Prefix = "prefix";
        public const string Auto = "auto";

        public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
        {
            None,
            Prefix,
            Auto
        };
    }

    public static class HealthStates
    {
        public const string Unknown = "unknown";
        public const string Online = "online";
        public const string Degraded = "degraded";
        public const string Offline = "offline";
        public const string Paused = "paused";
    }

    public static class ErrorCodes
    {
        public const string ValidationFailed = "VALIDATION_FAILED";
        public const string NotFound = "NOT_FOUND";
        public const string Conflict = "CONFLICT";
        public const string SsrfBlocked = "SSRF_BLOCKED";
        public const string SecretVaultError = "SECRET_VAULT_ERROR";
        public const string UpstreamOffline = "UPSTREAM_OFFLINE";
        public const string UpstreamPaused = "UPSTREAM_PAUSED";
        public const string UpstreamTimeout = "UPSTREAM_TIMEOUT";
        public const string UpstreamProtocolError = "UPSTREAM_PROTOCOL_ERROR";
        public const string ProfileNotFound = "PROFILE_NOT_FOUND";
        public const string ProfileScopeMismatch = "PROFILE_SCOPE_MISMATCH";
        public const string ToolNotFound = "TOOL_NOT_FOUND";
        public const string DcrDisabled = "DCR_DISABLED";
        public const string DcrQuotaExceeded = "DCR_QUOTA_EXCEEDED";
        public const string StdioDisabled = "STDIO_DISABLED";
        public const string StdioCommandBlocked = "STDIO_COMMAND_BLOCKED";
        public const string InvalidWorkingDirectory = "INVALID_WORKING_DIRECTORY";
        public const string SettingReadOnly = "SETTING_READ_ONLY";
        public const string UnknownSettingKey = "UNKNOWN_SETTING_KEY";
        public const string SensitiveConfirmationRequired = "SENSITIVE_CONFIRMATION_REQUIRED";
    }

    public static class TokenPrefixes
    {
        public const string PatLive = "mur_live_";
        public const string OAuthAccess = "mur_at_";
        public const string OAuthRefresh = "mur_rt_";
        public const string ClientSecret = "mur_sec_";
        public const string ClientId = "mur_client_";
    }
}
