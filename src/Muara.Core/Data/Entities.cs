namespace Muara.Core.Data;

public sealed class UpstreamEntity
{
    public string Id { get; set; } = string.Empty;
    public string Slug { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string TransportType { get; set; } = "streamable_http";
    public string? StdioCommand { get; set; }
    public string? StdioArgsJson { get; set; }
    public string? StdioWorkingDir { get; set; }
    public string? StdioEnvJson { get; set; }
    public byte[]? EncryptedEnvSecret { get; set; }
    public byte[]? EnvSecretNonce { get; set; }
    public byte[]? EnvSecretTag { get; set; }
    public bool Enabled { get; set; } = true;
    public string AuthType { get; set; } = "none";
    public string? AuthHeaderName { get; set; }
    public byte[]? EncryptedSecret { get; set; }
    public byte[]? SecretNonce { get; set; }
    public byte[]? SecretTag { get; set; }
    public string ToolPrefixMode { get; set; } = "auto";
    public int DiscoveryTimeoutSec { get; set; } = 5;
    public int CallTimeoutSec { get; set; } = 60;
    public string HealthState { get; set; } = "unknown";
    public string? LastCheckedUtc { get; set; }
    public string? LastError { get; set; }
    public string CreatedUtc { get; set; } = string.Empty;
    public string UpdatedUtc { get; set; } = string.Empty;

    public List<ProfileUpstreamEntity> ProfileUpstreams { get; set; } = [];
}

public sealed class ProfileEntity
{
    public string Id { get; set; } = string.Empty;
    public string Slug { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public bool IsDefault { get; set; }
    public string? Description { get; set; }
    public string CreatedUtc { get; set; } = string.Empty;
    public string UpdatedUtc { get; set; } = string.Empty;

    public List<ProfileUpstreamEntity> ProfileUpstreams { get; set; } = [];
}

public sealed class ProfileUpstreamEntity
{
    public string ProfileId { get; set; } = string.Empty;
    public string UpstreamId { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;

    public ProfileEntity Profile { get; set; } = null!;
    public UpstreamEntity Upstream { get; set; } = null!;
}

public sealed class PatEntity
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string TokenPrefix { get; set; } = string.Empty;
    public string TokenHash { get; set; } = string.Empty;
    public string? ProfileSlug { get; set; }
    public string? ExpiresUtc { get; set; }
    public string? RevokedUtc { get; set; }
    public string? LastUsedUtc { get; set; }
    public string CreatedUtc { get; set; } = string.Empty;
}

public sealed class OAuthClientEntity
{
    public string ClientId { get; set; } = string.Empty;
    public string ClientName { get; set; } = string.Empty;
    public string? ClientSecretHash { get; set; }
    public string RedirectUrisJson { get; set; } = "[]";
    public string GrantTypesJson { get; set; } = "[\"authorization_code\",\"refresh_token\"]";
    public string? AllowedProfileSlug { get; set; }
    public bool IsDynamic { get; set; }
    public string TokenEndpointAuthMethod { get; set; } = "none";
    public string? ExpiresUtc { get; set; }
    public string? ClientIpHash { get; set; }
    public string CreatedUtc { get; set; } = string.Empty;
    public string? RevokedUtc { get; set; }
}

public sealed class OAuthAuthCodeEntity
{
    public string CodeHash { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string RedirectUri { get; set; } = string.Empty;
    public string CodeChallenge { get; set; } = string.Empty;
    public string CodeChallengeMethod { get; set; } = "S256";
    public string Scope { get; set; } = string.Empty;
    public string ProfileSlug { get; set; } = string.Empty;
    public string ExpiresUtc { get; set; } = string.Empty;
    public string? ConsumedUtc { get; set; }
}

public sealed class OAuthTokenEntity
{
    public string TokenHash { get; set; } = string.Empty;
    public string TokenType { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string Scope { get; set; } = string.Empty;
    public string ProfileSlug { get; set; } = string.Empty;
    public string FamilyId { get; set; } = string.Empty;
    public string ExpiresUtc { get; set; } = string.Empty;
    public string? RevokedUtc { get; set; }
    public string CreatedUtc { get; set; } = string.Empty;
}

public sealed class AdminSessionEntity
{
    public string SessionHash { get; set; } = string.Empty;
    public string CsrfNonce { get; set; } = string.Empty;
    public string ExpiresUtc { get; set; } = string.Empty;
    public string? RevokedUtc { get; set; }
    public string CreatedUtc { get; set; } = string.Empty;
}

public sealed class AuditLogEntity
{
    public string Id { get; set; } = string.Empty;
    public string TimestampUtc { get; set; } = string.Empty;
    public string RequestId { get; set; } = string.Empty;
    public string ActorType { get; set; } = string.Empty;
    public string? ClientId { get; set; }
    public string? ActorName { get; set; }
    public string? ProfileSlug { get; set; }
    public string? UpstreamSlug { get; set; }
    public string? TransportType { get; set; }
    public string? ToolName { get; set; }
    public string Decision { get; set; } = string.Empty;
    public string? ErrorCode { get; set; }
    public long DurationMs { get; set; }
    public string Summary { get; set; } = string.Empty;
}

public sealed class SettingEntity
{
    public string Key { get; set; } = string.Empty;
    public string ValueJson { get; set; } = string.Empty;
    public string UpdatedUtc { get; set; } = string.Empty;
}
