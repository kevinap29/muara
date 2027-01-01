using System.Text.Json;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;

namespace Muara.Core.Contracts;

public sealed record EncryptedSecretEnvelope(byte[] Ciphertext, byte[] Nonce, byte[] Tag);

public interface ISecretVault
{
    Result<EncryptedSecretEnvelope> Encrypt(string plaintext, string? associatedData = null);
    Result<string> Decrypt(EncryptedSecretEnvelope envelope, string? associatedData = null);
}

public sealed record UpstreamTarget(
    string Id,
    string Slug,
    string DisplayName,
    string Url,
    bool Enabled,
    string AuthType,
    string? AuthHeaderName,
    string? SecretPlaintext,
    string ToolPrefixMode,
    int DiscoveryTimeoutSec,
    int CallTimeoutSec,
    string ConfigFingerprint,
    string TransportType = MuaraConstants.TransportTypes.StreamableHttp,
    string? StdioCommand = null,
    IReadOnlyList<string>? StdioArgs = null,
    string? StdioWorkingDir = null,
    IReadOnlyDictionary<string, string>? StdioEnv = null,
    IReadOnlyDictionary<string, string>? StdioSecretEnv = null,
    string? EnvSecretFingerprint = null);

public sealed record UpstreamDiscoveryResult(
    bool Reachable,
    string? ServerName,
    string? ServerVersion,
    long LatencyMs,
    IReadOnlyList<Tool> Tools,
    string? ErrorCode,
    string? Message);

public interface IUpstreamProxyClient : IAsyncDisposable
{
    Task<UpstreamDiscoveryResult> DiscoverToolsAsync(UpstreamTarget upstream, CancellationToken ct = default);

    Task<CallToolResult> CallToolAsync(
        UpstreamTarget upstream,
        string upstreamToolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        string profileSlug,
        CancellationToken ct = default);

    Task InvalidateSessionAsync(string upstreamSlug, CancellationToken ct = default);
}

public sealed record CircuitBreakerSnapshot(
    string UpstreamSlug,
    string HealthState,
    int ConsecutiveFailures,
    DateTimeOffset? LastCheckedUtc,
    DateTimeOffset? NextRetryUtc,
    string? LastError);

public interface IUpstreamCircuitBreaker
{
    bool CanAttempt(string upstreamSlug);
    void RecordSuccess(string upstreamSlug);
    void RecordFailure(string upstreamSlug, string errorCode);
    void SetPaused(string upstreamSlug, bool paused);
    void Remove(string upstreamSlug);
    CircuitBreakerSnapshot GetSnapshot(string upstreamSlug);
    IReadOnlyDictionary<string, CircuitBreakerSnapshot> GetAllSnapshots();
}

public sealed record ToolRouteEntry(
    string PublicToolName,
    string UpstreamSlug,
    string UpstreamToolName,
    Tool ToolDefinition);

public sealed record AggregatedProfileCatalog(
    string ProfileSlug,
    IReadOnlyList<Tool> Tools,
    IReadOnlyDictionary<string, ToolRouteEntry> Routes,
    IReadOnlyList<string> OfflineUpstreams,
    IReadOnlyList<string> PausedUpstreams);

public sealed record UpstreamDto(
    string Id,
    string Slug,
    string DisplayName,
    string Url,
    bool Enabled,
    string AuthType,
    string? AuthHeaderName,
    bool HasSecret,
    string ToolPrefixMode,
    int DiscoveryTimeoutSec,
    int CallTimeoutSec,
    string HealthState,
    DateTimeOffset? LastCheckedUtc,
    string? LastError,
    int DiscoveredToolCount,
    string TransportType = MuaraConstants.TransportTypes.StreamableHttp,
    string? StdioCommand = null,
    IReadOnlyList<string>? StdioArgs = null,
    string? StdioWorkingDir = null,
    IReadOnlyDictionary<string, string>? StdioEnv = null,
    bool HasEnvSecrets = false);

public sealed record ProfileDto(
    string Id,
    string Slug,
    string DisplayName,
    bool IsDefault,
    string? Description,
    string EndpointPath,
    IReadOnlyList<string> UpstreamSlugs,
    int ActiveToolCount);

public sealed record ToolCallExecution(CallToolResult Result, string? UpstreamSlug, string? TransportType);

public interface IToolCatalogAggregator
{
    event EventHandler<string>? CatalogChanged;

    Task RefreshAllAsync(CancellationToken ct = default);
    Task<UpstreamDiscoveryResult> RefreshUpstreamAsync(string upstreamSlug, CancellationToken ct = default);
    Task<Result<AggregatedProfileCatalog>> GetProfileCatalogAsync(string profileSlug, CancellationToken ct = default);
    Task<CallToolResult> CallToolAsync(
        string profileSlug,
        string publicToolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        CancellationToken ct = default);
    Task<ToolCallExecution> CallToolWithMetadataAsync(
        string profileSlug,
        string publicToolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        CancellationToken ct = default);
    int GetDiscoveredToolCount(string upstreamSlug);
    IReadOnlyList<Tool> GetUpstreamToolsSnapshot(string upstreamSlug);
    void EvictUpstream(string upstreamSlug);
}
