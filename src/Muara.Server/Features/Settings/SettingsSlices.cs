using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Core.Mediator;
using Muara.Server.Services;

namespace Muara.Server.Features.Settings;

public sealed record SettingItemDto(
    string Key,
    string Category,
    string Tier,
    object Value,
    object EffectiveDefault,
    string Source,
    string ValueType,
    int? Min,
    int? Max,
    bool RequiresRestart,
    bool PendingRestart,
    bool Sensitive,
    bool ReadOnly,
    string Description);

public sealed record ReadOnlySecurityItemDto(
    string Key,
    string Value,
    string Source);

public sealed record SettingsResponseDto(
    IReadOnlyList<SettingItemDto> Settings,
    IReadOnlyList<ReadOnlySecurityItemDto> ReadOnlySecurity,
    bool HasPendingRestart);

public sealed record UpdateSettingsRequest(
    Dictionary<string, JsonElement>? Updates,
    bool ConfirmSensitive = false);

public sealed record GetSettingsQuery : IRequest<Result<SettingsResponseDto>>;

public sealed record UpdateSettingsCommand(
    Dictionary<string, JsonElement>? Updates,
    bool ConfirmSensitive,
    string RequestId) : IRequest<Result<SettingsResponseDto>>;

public sealed record ResetSettingCommand(
    string? Key,
    string RequestId) : IRequest<Result<SettingsResponseDto>>;

public sealed class GetSettingsHandler(
    GatewaySettingsProvider settingsProvider,
    IOptions<MuaraOptions> options,
    IConfiguration configuration) : IRequestHandler<GetSettingsQuery, Result<SettingsResponseDto>>
{
    public Task<Result<SettingsResponseDto>> HandleAsync(GetSettingsQuery request, CancellationToken ct = default)
    {
        var dto = SettingsProjectionHelper.BuildResponse(settingsProvider, options.Value, configuration);
        return Task.FromResult(Result<SettingsResponseDto>.Success(dto));
    }
}

public sealed class UpdateSettingsHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    GatewaySettingsProvider settingsProvider,
    IOptions<MuaraOptions> options,
    IConfiguration configuration,
    IAuditLogWriter auditLogWriter,
    AdminEventBroadcaster eventBroadcaster) : IRequestHandler<UpdateSettingsCommand, Result<SettingsResponseDto>>
{
    public async Task<Result<SettingsResponseDto>> HandleAsync(
        UpdateSettingsCommand request,
        CancellationToken ct = default)
    {
        if (request.Updates is null || request.Updates.Count == 0)
        {
            return Result<SettingsResponseDto>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Provide at least one setting update.");
        }

        if (request.Updates.Count > SettingKeyRegistry.All.Count)
        {
            return Result<SettingsResponseDto>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Cannot update more than {SettingKeyRegistry.All.Count} settings in a single request.");
        }

        var currentSnapshot = settingsProvider.Current;
        var validated = new List<(SettingDescriptor Descriptor, object OldValue, object NewValue, string ValueJson)>(
            request.Updates.Count);
        var seenKeys = new HashSet<string>(StringComparer.Ordinal);

        foreach (var (rawKey, rawElement) in request.Updates)
        {
            var key = rawKey?.Trim() ?? string.Empty;
            if (!seenKeys.Add(key))
            {
                return Result<SettingsResponseDto>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    $"Duplicate setting key '{key}' in updates.");
            }

            if (SettingKeyRegistry.IsReadOnlyKey(key))
            {
                return Result<SettingsResponseDto>.Failure(
                    MuaraConstants.ErrorCodes.SettingReadOnly,
                    $"Setting '{key}' is read-only and must be configured via environment variables.");
            }

            if (!SettingKeyRegistry.TryGet(key, out var descriptor))
            {
                return Result<SettingsResponseDto>.Failure(
                    MuaraConstants.ErrorCodes.UnknownSettingKey,
                    $"Setting '{key}' is not a recognized runtime setting.");
            }

            var parsed = SettingKeyRegistry.ParseAndValidateValue(descriptor, rawElement);
            if (parsed.IsFailure)
            {
                return Result<SettingsResponseDto>.Failure(parsed.Error!);
            }

            var oldValue = currentSnapshot.GetValue(descriptor.Key);
            var newValue = parsed.Value!;
            if (descriptor.Sensitive &&
                !SettingKeyRegistry.AreValuesEqual(descriptor, oldValue, newValue) &&
                !request.ConfirmSensitive)
            {
                return Result<SettingsResponseDto>.Failure(
                    MuaraConstants.ErrorCodes.SensitiveConfirmationRequired,
                    $"Changing sensitive setting '{descriptor.Key}' requires confirmSensitive=true.");
            }

            validated.Add((descriptor, oldValue, newValue, SettingKeyRegistry.SerializeValue(newValue)));
        }

        var nowIso = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);

        // Release DB context and write lock BEFORE writing audit log (AuditLogWriter opens its own DbContext).
        await using (var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false))
        {
            await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);

            var targetKeys = validated.Select(v => v.Descriptor.Key).ToList();
            var existingRows = await db.Settings
                .Where(s => targetKeys.Contains(s.Key))
                .ToDictionaryAsync(s => s.Key, StringComparer.Ordinal, ct)
                .ConfigureAwait(false);

            foreach (var item in validated)
            {
                if (existingRows.TryGetValue(item.Descriptor.Key, out var entity))
                {
                    entity.ValueJson = item.ValueJson;
                    entity.UpdatedUtc = nowIso;
                }
                else
                {
                    db.Settings.Add(new SettingEntity
                    {
                        Key = item.Descriptor.Key,
                        ValueJson = item.ValueJson,
                        UpdatedUtc = nowIso
                    });
                }
            }

            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        await settingsProvider.ReloadAsync(ct).ConfigureAwait(false);

        var summaryParts = validated
            .Select(v =>
                $"{v.Descriptor.Key}: {SettingKeyRegistry.FormatValueForAudit(v.Descriptor, v.OldValue)} -> {SettingKeyRegistry.FormatValueForAudit(v.Descriptor, v.NewValue)}")
            .ToList();

        await auditLogWriter.WriteAsync(
            new AuditLogEntry(
                request.RequestId,
                ServerConstants.ActorTypes.Admin,
                ProfileSlug: null,
                UpstreamSlug: null,
                ToolName: "settings.update",
                ServerConstants.Decisions.Allow,
                ErrorCode: null,
                DurationMs: 0,
                Summary: $"Updated settings: {string.Join("; ", summaryParts)}"),
            ct).ConfigureAwait(false);

        // Zero-payload SSE event so connected tabs re-fetch authoritative state.
        eventBroadcaster.Publish("settings_changed");

        var dto = SettingsProjectionHelper.BuildResponse(settingsProvider, options.Value, configuration);
        return Result<SettingsResponseDto>.Success(dto);
    }
}

public sealed class ResetSettingHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    GatewaySettingsProvider settingsProvider,
    IOptions<MuaraOptions> options,
    IConfiguration configuration,
    IAuditLogWriter auditLogWriter,
    AdminEventBroadcaster eventBroadcaster) : IRequestHandler<ResetSettingCommand, Result<SettingsResponseDto>>
{
    public async Task<Result<SettingsResponseDto>> HandleAsync(
        ResetSettingCommand request,
        CancellationToken ct = default)
    {
        var key = request.Key?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(key))
        {
            return Result<SettingsResponseDto>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Setting key query parameter is required.");
        }

        if (SettingKeyRegistry.IsReadOnlyKey(key))
        {
            return Result<SettingsResponseDto>.Failure(
                MuaraConstants.ErrorCodes.SettingReadOnly,
                $"Setting '{key}' is read-only and cannot be reset via API.");
        }

        if (!SettingKeyRegistry.TryGet(key, out var descriptor))
        {
            return Result<SettingsResponseDto>.Failure(
                MuaraConstants.ErrorCodes.UnknownSettingKey,
                $"Setting '{key}' is not a recognized runtime setting.");
        }

        var oldValue = settingsProvider.Current.GetValue(descriptor.Key);

        int deleted;
        await using (var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false))
        {
            deleted = await db.Settings
                .Where(s => s.Key == descriptor.Key)
                .ExecuteDeleteAsync(ct)
                .ConfigureAwait(false);
        }

        var nextSnapshot = await settingsProvider.ReloadAsync(ct).ConfigureAwait(false);
        var newValue = nextSnapshot.GetValue(descriptor.Key);
        var newSource = SettingKeyRegistry.ToApiSource(nextSnapshot.GetSource(descriptor.Key));

        await auditLogWriter.WriteAsync(
            new AuditLogEntry(
                request.RequestId,
                ServerConstants.ActorTypes.Admin,
                ProfileSlug: null,
                UpstreamSlug: null,
                ToolName: "settings.reset",
                ServerConstants.Decisions.Allow,
                ErrorCode: null,
                DurationMs: 0,
                Summary: deleted > 0
                    ? $"Reset setting {descriptor.Key}: {SettingKeyRegistry.FormatValueForAudit(descriptor, oldValue)} -> {SettingKeyRegistry.FormatValueForAudit(descriptor, newValue)} (source={newSource})."
                    : $"Reset setting {descriptor.Key}: no DB override present (source={newSource})."),
            ct).ConfigureAwait(false);

        eventBroadcaster.Publish("settings_changed");

        var dto = SettingsProjectionHelper.BuildResponse(settingsProvider, options.Value, configuration);
        return Result<SettingsResponseDto>.Success(dto);
    }
}

internal static class SettingsProjectionHelper
{
    public static SettingsResponseDto BuildResponse(
        GatewaySettingsProvider settingsProvider,
        MuaraOptions options,
        IConfiguration configuration)
    {
        var current = settingsProvider.Current;
        var baseSnapshot = settingsProvider.BaseSnapshot;

        var settings = new List<SettingItemDto>(SettingKeyRegistry.All.Count);
        foreach (var descriptor in SettingKeyRegistry.All)
        {
            settings.Add(new SettingItemDto(
                Key: descriptor.Key,
                Category: descriptor.Category,
                Tier: descriptor.Tier,
                Value: current.GetValue(descriptor.Key),
                EffectiveDefault: baseSnapshot.GetValue(descriptor.Key),
                Source: SettingKeyRegistry.ToApiSource(current.GetSource(descriptor.Key)),
                ValueType: descriptor.ValueType,
                Min: descriptor.Min,
                Max: descriptor.Max,
                RequiresRestart: descriptor.RequiresRestart,
                PendingRestart: current.IsPendingRestart(descriptor.Key),
                Sensitive: descriptor.Sensitive,
                ReadOnly: false,
                Description: descriptor.Description));
        }

        var readOnlySecurity = new List<ReadOnlySecurityItemDto>
        {
            BuildScalar("Host.PublicBindAddress", options.Host.PublicBindAddress, configuration),
            BuildScalar("Host.PublicPort", options.Host.PublicPort.ToString(CultureInfo.InvariantCulture), configuration),
            BuildScalar("Host.AdminBindAddress", options.Host.AdminBindAddress, configuration),
            BuildScalar("Host.AdminPort", options.Host.AdminPort.ToString(CultureInfo.InvariantCulture), configuration),
            BuildScalar("Host.PublicBaseUrl", string.IsNullOrWhiteSpace(options.Host.PublicBaseUrl) ? "(unset)" : options.Host.PublicBaseUrl.Trim(), configuration),
            BuildScalar("Host.TrustProxyHeaders", FormatBool(options.Host.TrustProxyHeaders), configuration),
            BuildScalar("Host.TrustCloudflareHeaders", FormatBool(options.Host.TrustCloudflareHeaders), configuration),
            BuildList("Host.TrustedProxyNetworks", options.Host.TrustedProxyNetworks, configuration),
            BuildList("Host.AllowedAdminHosts", options.Host.AllowedAdminHosts, configuration),
            // Never expose raw secrets or password hashes — only presence indicator.
            BuildMasterKeyPosture(options),
            BuildScalar("Security.OwnerPassphraseHash", string.IsNullOrWhiteSpace(options.Security.OwnerPassphraseHash) ? "missing" : "configured", configuration),
            BuildScalar("Security.AllowPrivateNetworkUpstreams", FormatBool(options.Security.AllowPrivateNetworkUpstreams), configuration),
            BuildScalar("Security.AllowStdioUpstreams", FormatBool(options.Security.AllowStdioUpstreams), configuration),
            BuildList("Security.AllowedStdioCommands", options.Security.AllowedStdioCommands, configuration),
            BuildList("Security.AllowedStdioWorkingDirs", options.Security.AllowedStdioWorkingDirs, configuration),
            BuildScalar("Security.AllowLivePayloadCapture", FormatBool(options.Security.AllowLivePayloadCapture), configuration)
        };

        return new SettingsResponseDto(
            Settings: settings,
            ReadOnlySecurity: readOnlySecurity,
            HasPendingRestart: current.HasPendingRestart);
    }

    private static ReadOnlySecurityItemDto BuildMasterKeyPosture(MuaraOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.Security.MasterKey))
        {
            return new ReadOnlySecurityItemDto("Security.MasterKey", "configured (env)", "env");
        }

        try
        {
            var dataDir = MuaraOptions.ResolveDataDirectory(options.DataDirectory);
            var keyPath = Path.Combine(dataDir, MuaraConstants.DefaultMasterKeyFileName);
            var info = new FileInfo(keyPath);
            if (info.Exists && info.Length > 0)
            {
                return new ReadOnlySecurityItemDto("Security.MasterKey", "configured (file)", "file");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return new ReadOnlySecurityItemDto("Security.MasterKey", "missing", "default");
        }

        return new ReadOnlySecurityItemDto("Security.MasterKey", "missing", "default");
    }

    private static ReadOnlySecurityItemDto BuildScalar(string key, string value, IConfiguration configuration) =>
        new(key, value, DetectSource(configuration, key, isList: false));

    private static ReadOnlySecurityItemDto BuildList(string key, IReadOnlyList<string> values, IConfiguration configuration) =>
        new(
            key,
            values.Count == 0 ? "(none)" : string.Join(", ", values),
            DetectSource(configuration, key, isList: true));

    private static string FormatBool(bool value) => value ? "true" : "false";

    private static string DetectSource(IConfiguration configuration, string key, bool isList)
    {
        var keyPath = $"{MuaraOptions.SectionName}:{key.Replace('.', ':')}";
        if (configuration is IConfigurationRoot root)
        {
            foreach (var provider in root.Providers)
            {
                if (isList)
                {
                    if (provider.GetChildKeys([], keyPath).Any() ||
                        (provider.TryGet(keyPath, out var exact) && exact == ""))
                    {
                        return "env";
                    }
                }
                else if (provider.TryGet(keyPath, out var value) && value is not null)
                {
                    return "env";
                }
            }

            return "default";
        }

        if (isList)
        {
            var section = configuration.GetSection(keyPath);
            return section.GetChildren().Any() || section.Value == "" ? "env" : "default";
        }

        return configuration[keyPath] is not null ? "env" : "default";
    }
}
