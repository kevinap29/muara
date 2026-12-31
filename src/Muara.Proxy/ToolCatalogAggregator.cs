using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Security;

namespace Muara.Proxy;

public sealed class ToolCatalogAggregator(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    ISecretVault secretVault,
    IUpstreamProxyClient proxyClient,
    IUpstreamCircuitBreaker circuitBreaker,
    ILogger<ToolCatalogAggregator> logger) : IToolCatalogAggregator
{
    private static readonly HashSet<string> FailureGatewayErrorCodes = new(StringComparer.Ordinal)
    {
        MuaraConstants.ErrorCodes.UpstreamOffline,
        MuaraConstants.ErrorCodes.UpstreamTimeout,
        MuaraConstants.ErrorCodes.UpstreamProtocolError,
        MuaraConstants.ErrorCodes.SsrfBlocked,
        MuaraConstants.ErrorCodes.SecretVaultError,
        MuaraConstants.ErrorCodes.StdioDisabled,
        MuaraConstants.ErrorCodes.StdioCommandBlocked,
        MuaraConstants.ErrorCodes.InvalidWorkingDirectory
    };

    private readonly ConcurrentDictionary<string, IReadOnlyList<Tool>> _discoveredTools = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _toolFingerprints = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _refreshGates = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _upstreamGenerations = new(StringComparer.Ordinal);

    public event EventHandler<string>? CatalogChanged;

    public int GetDiscoveredToolCount(string upstreamSlug) =>
        _discoveredTools.TryGetValue(upstreamSlug, out var tools) ? tools.Count : 0;

    public IReadOnlyList<Tool> GetUpstreamToolsSnapshot(string upstreamSlug) =>
        _discoveredTools.TryGetValue(upstreamSlug, out var tools) ? tools : [];

    public void EvictUpstream(string upstreamSlug)
    {
        if (EvictUpstreamCore(upstreamSlug))
        {
            CatalogChanged?.Invoke(this, upstreamSlug);
        }
    }

    private bool EvictUpstreamCore(string upstreamSlug)
    {
        _upstreamGenerations.AddOrUpdate(upstreamSlug, 1, static (_, current) => current + 1);
        var removed = _discoveredTools.TryRemove(upstreamSlug, out _);
        _toolFingerprints.TryRemove(upstreamSlug, out _);
        return removed;
    }

    public async Task RefreshAllAsync(CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var upstreams = await db.Upstreams
            .AsNoTracking()
            .OrderBy(u => u.Slug)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var tasks = upstreams.Select(u => RefreshEntityAsync(u, forceAttempt: false, ct));
        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    public async Task<UpstreamDiscoveryResult> RefreshUpstreamAsync(string upstreamSlug, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var entity = await db.Upstreams
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Slug == upstreamSlug, ct)
            .ConfigureAwait(false);

        if (entity is null)
        {
            EvictUpstream(upstreamSlug);
            return new UpstreamDiscoveryResult(
                false,
                null,
                null,
                0,
                [],
                MuaraConstants.ErrorCodes.NotFound,
                $"Upstream '{upstreamSlug}' was not found.");
        }

        return await RefreshEntityAsync(entity, forceAttempt: true, ct).ConfigureAwait(false);
    }

    public async Task<Result<AggregatedProfileCatalog>> GetProfileCatalogAsync(
        string profileSlug,
        CancellationToken ct = default)
    {
        var normalizedSlug = string.IsNullOrWhiteSpace(profileSlug)
            ? MuaraConstants.DefaultProfileSlug
            : profileSlug.Trim();

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var profile = await db.Profiles
            .AsNoTracking()
            .Include(p => p.ProfileUpstreams)
            .ThenInclude(pu => pu.Upstream)
            .FirstOrDefaultAsync(p => p.Slug == normalizedSlug, ct)
            .ConfigureAwait(false);

        if (profile is null)
        {
            return Result<AggregatedProfileCatalog>.Failure(
                MuaraConstants.ErrorCodes.ProfileNotFound,
                $"Virtual profile '{normalizedSlug}' was not found.");
        }

        var attachedUpstreams = profile.ProfileUpstreams
            .Where(pu => pu.Enabled)
            .Select(pu => pu.Upstream)
            .OrderBy(u => u.Slug, StringComparer.Ordinal)
            .ToList();

        var discoveryTasks = new List<Task>();
        foreach (var upstream in attachedUpstreams)
        {
            if (!upstream.Enabled)
            {
                circuitBreaker.SetPaused(upstream.Slug, paused: true);
                EvictUpstream(upstream.Slug);
                continue;
            }

            if (!_discoveredTools.ContainsKey(upstream.Slug) && circuitBreaker.CanAttempt(upstream.Slug))
            {
                discoveryTasks.Add(RefreshEntityAsync(upstream, forceAttempt: false, ct));
            }
        }

        if (discoveryTasks.Count > 0)
        {
            await Task.WhenAll(discoveryTasks).ConfigureAwait(false);
        }

        var batches = new List<UpstreamToolBatch>();
        var offlineUpstreams = new List<string>();
        var pausedUpstreams = new List<string>();

        foreach (var upstream in attachedUpstreams)
        {
            if (!upstream.Enabled)
            {
                pausedUpstreams.Add(upstream.Slug);
                continue;
            }

            var snapshot = circuitBreaker.GetSnapshot(upstream.Slug);
            if (string.Equals(snapshot.HealthState, MuaraConstants.HealthStates.Offline, StringComparison.Ordinal))
            {
                offlineUpstreams.Add(upstream.Slug);
                continue;
            }

            if (_discoveredTools.TryGetValue(upstream.Slug, out var tools) && tools.Count > 0)
            {
                batches.Add(new UpstreamToolBatch(upstream.Slug, upstream.ToolPrefixMode, tools));
            }
            else if (string.Equals(snapshot.HealthState, MuaraConstants.HealthStates.Degraded, StringComparison.Ordinal))
            {
                offlineUpstreams.Add(upstream.Slug);
            }
        }

        var merged = ToolCatalogMerger.Merge(normalizedSlug, batches, offlineUpstreams, pausedUpstreams);
        return Result<AggregatedProfileCatalog>.Success(merged);
    }

    public async Task<CallToolResult> CallToolAsync(
        string profileSlug,
        string publicToolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        CancellationToken ct = default)
    {
        var normalizedProfile = string.IsNullOrWhiteSpace(profileSlug)
            ? MuaraConstants.DefaultProfileSlug
            : profileSlug.Trim();

        var catalogResult = await GetProfileCatalogAsync(normalizedProfile, ct).ConfigureAwait(false);
        if (catalogResult.IsFailure)
        {
            return McpErrorResultBuilder.Create(
                catalogResult.Error!.ErrorCode,
                upstream: null,
                profile: normalizedProfile,
                message: catalogResult.Error.Message,
                retryable: false);
        }

        var catalog = catalogResult.Value!;
        if (!catalog.Routes.TryGetValue(publicToolName, out var route))
        {
            // Check if the tool belongs to a paused or offline upstream in this profile to give a crisp diagnostic.
            var fallbackError = await TryResolveUnavailableUpstreamErrorAsync(normalizedProfile, publicToolName, ct)
                .ConfigureAwait(false);
            return fallbackError ?? McpErrorResultBuilder.Create(
                MuaraConstants.ErrorCodes.ToolNotFound,
                upstream: null,
                profile: normalizedProfile,
                message: $"Tool '{publicToolName}' is not available in profile '{normalizedProfile}'.",
                retryable: false);
        }

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var upstreamEntity = await db.Upstreams
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Slug == route.UpstreamSlug, ct)
            .ConfigureAwait(false);

        if (upstreamEntity is null)
        {
            return McpErrorResultBuilder.Create(
                MuaraConstants.ErrorCodes.ToolNotFound,
                route.UpstreamSlug,
                normalizedProfile,
                $"Upstream '{route.UpstreamSlug}' no longer exists.",
                retryable: false);
        }

        if (!upstreamEntity.Enabled)
        {
            circuitBreaker.SetPaused(upstreamEntity.Slug, paused: true);
            return McpErrorResultBuilder.Create(
                MuaraConstants.ErrorCodes.UpstreamPaused,
                upstreamEntity.Slug,
                normalizedProfile,
                $"Upstream '{upstreamEntity.Slug}' is paused.",
                retryable: false);
        }

        if (!circuitBreaker.CanAttempt(upstreamEntity.Slug))
        {
            return McpErrorResultBuilder.Create(
                MuaraConstants.ErrorCodes.UpstreamOffline,
                upstreamEntity.Slug,
                normalizedProfile,
                $"Upstream '{upstreamEntity.Slug}' is currently unreachable.",
                retryable: true);
        }

        var targetResult = BuildTarget(upstreamEntity);
        if (targetResult.IsFailure)
        {
            var targetError = targetResult.Error!;
            circuitBreaker.RecordFailure(upstreamEntity.Slug, targetError.ErrorCode);
            await PersistHealthAsync(upstreamEntity.Slug, ct).ConfigureAwait(false);
            return McpErrorResultBuilder.Create(
                targetError.ErrorCode,
                upstreamEntity.Slug,
                normalizedProfile,
                targetError.Message,
                retryable: false);
        }

        var callResult = await proxyClient
            .CallToolAsync(targetResult.Value!, route.UpstreamToolName, arguments, normalizedProfile, ct)
            .ConfigureAwait(false);

        if (callResult.IsError == true &&
            TryExtractGatewayErrorCode(callResult, out var gatewayError) &&
            FailureGatewayErrorCodes.Contains(gatewayError))
        {
            circuitBreaker.RecordFailure(upstreamEntity.Slug, gatewayError);
            await PersistHealthAsync(upstreamEntity.Slug, ct).ConfigureAwait(false);
        }
        else
        {
            circuitBreaker.RecordSuccess(upstreamEntity.Slug);
        }

        return callResult;
    }

    private async Task<UpstreamDiscoveryResult> RefreshEntityAsync(
        UpstreamEntity entity,
        bool forceAttempt,
        CancellationToken ct)
    {
        var gate = _refreshGates.GetOrAdd(entity.Slug, static _ => new SemaphoreSlim(1, 1));
        var notifyCatalogChanged = false;
        UpstreamDiscoveryResult result;
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!entity.Enabled)
            {
                circuitBreaker.SetPaused(entity.Slug, paused: true);
                await proxyClient.InvalidateSessionAsync(entity.Slug, ct).ConfigureAwait(false);
                notifyCatalogChanged = EvictUpstreamCore(entity.Slug);
                await PersistHealthAsync(entity.Slug, ct).ConfigureAwait(false);

                result = new UpstreamDiscoveryResult(
                    false,
                    null,
                    null,
                    0,
                    [],
                    MuaraConstants.ErrorCodes.UpstreamPaused,
                    $"Upstream '{entity.Slug}' is paused.");
            }
            else if (!forceAttempt && _discoveredTools.TryGetValue(entity.Slug, out var cachedTools))
            {
                return new UpstreamDiscoveryResult(
                    true,
                    null,
                    null,
                    0,
                    cachedTools,
                    null,
                    null);
            }
            else if (!forceAttempt && !circuitBreaker.CanAttempt(entity.Slug))
            {
                return new UpstreamDiscoveryResult(
                    false,
                    null,
                    null,
                    0,
                    [],
                    MuaraConstants.ErrorCodes.UpstreamOffline,
                    $"Upstream '{entity.Slug}' circuit breaker is open.");
            }
            else
            {
                var startGeneration = _upstreamGenerations.GetOrAdd(entity.Slug, 0);

                var targetResult = BuildTarget(entity);
                if (targetResult.IsFailure)
                {
                    var targetError = targetResult.Error!;
                    if (_upstreamGenerations.GetOrAdd(entity.Slug, 0) == startGeneration)
                    {
                        circuitBreaker.RecordFailure(entity.Slug, targetError.ErrorCode);
                        await PersistHealthAsync(entity.Slug, ct).ConfigureAwait(false);
                    }

                    return new UpstreamDiscoveryResult(
                        false,
                        null,
                        null,
                        0,
                        [],
                        targetError.ErrorCode,
                        targetError.Message);
                }

                var discovery = await proxyClient.DiscoverToolsAsync(targetResult.Value!, ct).ConfigureAwait(false);

                // Prevent an in-flight discovery from overwriting state if the upstream was evicted, paused, or deleted.
                if (_upstreamGenerations.GetOrAdd(entity.Slug, 0) != startGeneration)
                {
                    return discovery;
                }

                if (discovery.Reachable)
                {
                    circuitBreaker.RecordSuccess(entity.Slug);
                    IReadOnlyList<Tool> immutableSnapshot = discovery.Tools.Count == 0
                        ? []
                        : Array.AsReadOnly(discovery.Tools.ToArray());
                    _discoveredTools[entity.Slug] = immutableSnapshot;

                    var newFp = ComputeToolsFingerprint(discovery.Tools);
                    var previousFp = _toolFingerprints.TryGetValue(entity.Slug, out var oldFp) ? oldFp : null;
                    _toolFingerprints[entity.Slug] = newFp;

                    await PersistHealthAsync(entity.Slug, ct).ConfigureAwait(false);
                    notifyCatalogChanged = !string.Equals(previousFp, newFp, StringComparison.Ordinal);
                }
                else
                {
                    circuitBreaker.RecordFailure(entity.Slug, discovery.ErrorCode ?? MuaraConstants.ErrorCodes.UpstreamOffline);
                    var snapshot = circuitBreaker.GetSnapshot(entity.Slug);
                    if (string.Equals(snapshot.HealthState, MuaraConstants.HealthStates.Offline, StringComparison.Ordinal))
                    {
                        var removed = _discoveredTools.TryRemove(entity.Slug, out _);
                        _toolFingerprints.TryRemove(entity.Slug, out _);
                        notifyCatalogChanged = removed;
                    }

                    await PersistHealthAsync(entity.Slug, ct).ConfigureAwait(false);
                    logger.LogDebug(
                        "Upstream '{Upstream}' refresh failed ({ErrorCode}); state={HealthState}.",
                        entity.Slug,
                        discovery.ErrorCode,
                        snapshot.HealthState);
                }

                result = discovery;
            }
        }
        finally
        {
            gate.Release();
        }

        if (notifyCatalogChanged)
        {
            CatalogChanged?.Invoke(this, entity.Slug);
        }

        return result;
    }

    private Result<UpstreamTarget> BuildTarget(UpstreamEntity entity)
    {
        var isStdio = string.Equals(entity.TransportType, MuaraConstants.TransportTypes.Stdio, StringComparison.Ordinal);
        string? secretPlaintext = null;
        IReadOnlyList<string>? stdioArgs = null;
        IReadOnlyDictionary<string, string>? stdioEnv = null;
        IReadOnlyDictionary<string, string>? stdioSecretEnv = null;
        string? envSecretFingerprint = null;

        if (!isStdio &&
            !string.Equals(entity.AuthType, MuaraConstants.AuthTypes.None, StringComparison.Ordinal) &&
            entity.EncryptedSecret is not null &&
            entity.SecretNonce is not null &&
            entity.SecretTag is not null)
        {
            var decrypted = secretVault.Decrypt(
                new EncryptedSecretEnvelope(
                    entity.EncryptedSecret,
                    entity.SecretNonce,
                    entity.SecretTag),
                AesGcmSecretVault.BuildUpstreamSecretAad(entity.Id));

            if (decrypted.IsFailure)
            {
                return Result<UpstreamTarget>.Failure(decrypted.Error!);
            }

            secretPlaintext = decrypted.Value;
        }

        if (isStdio)
        {
            if (!UpstreamJsonHelper.TryDeserializeArgs(entity.StdioArgsJson, out stdioArgs))
            {
                return Result<UpstreamTarget>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "Stored stdio arguments metadata is corrupted.");
            }

            if (!UpstreamJsonHelper.TryDeserializeMap(entity.StdioEnvJson, out stdioEnv))
            {
                return Result<UpstreamTarget>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "Stored stdio environment metadata is corrupted.");
            }

            var hasAnyEnvEnvelope = entity.EncryptedEnvSecret is not null ||
                                    entity.EnvSecretNonce is not null ||
                                    entity.EnvSecretTag is not null;

            if (hasAnyEnvEnvelope)
            {
                if (entity.EncryptedEnvSecret is null ||
                    entity.EnvSecretNonce is null ||
                    entity.EnvSecretTag is null)
                {
                    return Result<UpstreamTarget>.Failure(
                        MuaraConstants.ErrorCodes.SecretVaultError,
                        "Encrypted upstream environment secret envelope is incomplete.");
                }

                // Decrypt stdio secret env vars regardless of AuthType.
                var decryptedEnv = secretVault.Decrypt(
                    new EncryptedSecretEnvelope(
                        entity.EncryptedEnvSecret,
                        entity.EnvSecretNonce,
                        entity.EnvSecretTag),
                    AesGcmSecretVault.BuildUpstreamEnvSecretAad(entity.Id));

                if (decryptedEnv.IsFailure)
                {
                    return Result<UpstreamTarget>.Failure(decryptedEnv.Error!);
                }

                if (!UpstreamJsonHelper.TryDeserializeMap(decryptedEnv.Value, out stdioSecretEnv))
                {
                    return Result<UpstreamTarget>.Failure(
                        MuaraConstants.ErrorCodes.SecretVaultError,
                        "Decrypted upstream environment secret payload is invalid.");
                }

                envSecretFingerprint = string.Concat(
                    Convert.ToHexString(entity.EnvSecretTag),
                    ":",
                    Convert.ToHexString(entity.EnvSecretNonce));
            }
        }

        var fingerprintInput = string.Join(
            '|',
            entity.TransportType,
            entity.Url,
            entity.AuthType,
            entity.AuthHeaderName ?? string.Empty,
            entity.SecretNonce is null ? string.Empty : Convert.ToHexString(entity.SecretNonce),
            entity.StdioCommand ?? string.Empty,
            entity.StdioArgsJson ?? string.Empty,
            entity.StdioWorkingDir ?? string.Empty,
            entity.StdioEnvJson ?? string.Empty,
            envSecretFingerprint ?? string.Empty,
            entity.UpdatedUtc);

        var fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(fingerprintInput)));

        return Result<UpstreamTarget>.Success(new UpstreamTarget(
            entity.Id,
            entity.Slug,
            entity.DisplayName,
            entity.Url,
            entity.Enabled,
            entity.AuthType,
            entity.AuthHeaderName,
            secretPlaintext,
            entity.ToolPrefixMode,
            entity.DiscoveryTimeoutSec,
            entity.CallTimeoutSec,
            fingerprint,
            entity.TransportType,
            entity.StdioCommand,
            stdioArgs,
            entity.StdioWorkingDir,
            stdioEnv,
            stdioSecretEnv,
            envSecretFingerprint));
    }

    private async Task<CallToolResult?> TryResolveUnavailableUpstreamErrorAsync(
        string profileSlug,
        string publicToolName,
        CancellationToken ct)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var profile = await db.Profiles
            .AsNoTracking()
            .Include(p => p.ProfileUpstreams)
            .ThenInclude(pu => pu.Upstream)
            .FirstOrDefaultAsync(p => p.Slug == profileSlug, ct)
            .ConfigureAwait(false);

        if (profile is null)
        {
            return null;
        }

        // Direct prefix hint (e.g. "haspra__read_slices"), matched longest-slug-first to support slugs containing "__".
        var matched = profile.ProfileUpstreams
            .Where(pu => pu.Enabled)
            .Select(pu => pu.Upstream)
            .OrderByDescending(u => u.Slug.Length)
            .FirstOrDefault(u => publicToolName.StartsWith(u.Slug + "__", StringComparison.Ordinal));

        if (matched is not null)
        {
            if (!matched.Enabled)
            {
                return McpErrorResultBuilder.Create(
                    MuaraConstants.ErrorCodes.UpstreamPaused,
                    matched.Slug,
                    profileSlug,
                    $"Upstream '{matched.Slug}' is paused.",
                    retryable: false);
            }

            var snap = circuitBreaker.GetSnapshot(matched.Slug);
            if (string.Equals(snap.HealthState, MuaraConstants.HealthStates.Offline, StringComparison.Ordinal) ||
                string.Equals(snap.HealthState, MuaraConstants.HealthStates.Degraded, StringComparison.Ordinal))
            {
                return McpErrorResultBuilder.Create(
                    MuaraConstants.ErrorCodes.UpstreamOffline,
                    matched.Slug,
                    profileSlug,
                    $"Upstream '{matched.Slug}' is currently unreachable.",
                    retryable: true);
            }
        }

        // If exactly one upstream in this profile is paused or offline, surface that specific reason.
        var unavailable = profile.ProfileUpstreams
            .Where(pu => pu.Enabled)
            .Select(pu => pu.Upstream)
            .Select(u => new
            {
                u.Slug,
                Paused = !u.Enabled,
                State = circuitBreaker.GetSnapshot(u.Slug).HealthState
            })
            .Where(x => x.Paused ||
                        string.Equals(x.State, MuaraConstants.HealthStates.Offline, StringComparison.Ordinal) ||
                        string.Equals(x.State, MuaraConstants.HealthStates.Degraded, StringComparison.Ordinal))
            .ToList();

        if (unavailable.Count == 1)
        {
            var only = unavailable[0];
            return only.Paused
                ? McpErrorResultBuilder.Create(
                    MuaraConstants.ErrorCodes.UpstreamPaused,
                    only.Slug,
                    profileSlug,
                    $"Tool '{publicToolName}' is unavailable because upstream '{only.Slug}' is paused.",
                    retryable: false)
                : McpErrorResultBuilder.Create(
                    MuaraConstants.ErrorCodes.UpstreamOffline,
                    only.Slug,
                    profileSlug,
                    $"Tool '{publicToolName}' is unavailable because upstream '{only.Slug}' is currently unreachable.",
                    retryable: true);
        }

        return null;
    }

    private async Task PersistHealthAsync(string upstreamSlug, CancellationToken ct)
    {
        var snapshot = circuitBreaker.GetSnapshot(upstreamSlug);
        try
        {
            await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            var checkedUtc = (snapshot.LastCheckedUtc ?? DateTimeOffset.UtcNow)
                .ToString("O", CultureInfo.InvariantCulture);

            await db.Upstreams
                .Where(u => u.Slug == upstreamSlug)
                .ExecuteUpdateAsync(
                    setters => setters
                        .SetProperty(u => u.HealthState, snapshot.HealthState)
                        .SetProperty(u => u.LastCheckedUtc, checkedUtc)
                        .SetProperty(u => u.LastError, snapshot.LastError),
                    ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogDebug("Best-effort health persist skipped for '{Upstream}': {Type}", upstreamSlug, ex.GetType().Name);
        }
    }

    private static bool TryExtractGatewayErrorCode(CallToolResult result, out string errorCode)
    {
        errorCode = string.Empty;
        if (!McpErrorResultBuilder.IsGatewayError(result))
        {
            return false;
        }

        if (result.StructuredContent is { ValueKind: JsonValueKind.Object } obj &&
            obj.TryGetProperty("errorCode", out var prop) &&
            prop.ValueKind == JsonValueKind.String)
        {
            errorCode = prop.GetString() ?? string.Empty;
            return !string.IsNullOrEmpty(errorCode);
        }

        return false;
    }

    internal static string ComputeToolsFingerprint(IReadOnlyList<Tool> tools)
    {
        var sb = new StringBuilder();
        foreach (var tool in tools.OrderBy(t => t.Name, StringComparer.Ordinal))
        {
            sb.Append(tool.Name).Append('|')
              .Append(tool.Title).Append('|')
              .Append(tool.Description).Append('|')
              .Append(tool.InputSchema.GetRawText()).Append('|')
              .Append(tool.OutputSchema?.GetRawText()).Append('|');

            if (tool.Annotations is { } a)
            {
                sb.Append(a.Title).Append(',')
                  .Append(a.ReadOnlyHint?.ToString()).Append(',')
                  .Append(a.DestructiveHint?.ToString()).Append(',')
                  .Append(a.IdempotentHint?.ToString()).Append(',')
                  .Append(a.OpenWorldHint?.ToString());
            }

            sb.Append('|');
#pragma warning disable MCPEXP001
            sb.Append(tool.Execution is { } exec ? exec.TaskSupport.ToString() : string.Empty);
#pragma warning restore MCPEXP001
            sb.Append('|');

            if (tool.Icons is { Count: > 0 } icons)
            {
                foreach (var icon in icons)
                {
                    sb.Append(icon.Source).Append(',')
                      .Append(icon.MimeType).Append(',')
                      .Append(icon.Sizes is null ? string.Empty : string.Join(';', icon.Sizes)).Append(',')
                      .Append(icon.Theme).Append(';');
                }
            }

            sb.Append('|')
              .Append(tool.Meta?.ToJsonString())
              .Append('\n');
        }

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }
}
