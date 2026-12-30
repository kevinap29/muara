using System.Globalization;
using System.Text.RegularExpressions;
using FluentValidation;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Mediator;
using Muara.Core.Security;

namespace Muara.Core.Features.Upstreams;

public sealed record UpsertUpstreamCommand(
    string Slug,
    string DisplayName,
    string Url,
    bool Enabled = true,
    string AuthType = MuaraConstants.AuthTypes.None,
    string? AuthHeaderName = null,
    string? SecretPlaintext = null,
    bool ClearSecret = false,
    string ToolPrefixMode = MuaraConstants.ToolPrefixModes.Auto,
    int DiscoveryTimeoutSec = MuaraConstants.DefaultDiscoveryTimeoutSec,
    int CallTimeoutSec = MuaraConstants.DefaultCallTimeoutSec,
    bool AttachToDefaultProfileOnCreate = true) : IRequest<Result<UpstreamDto>>;

public sealed record GetUpstreamsQuery : IRequest<Result<IReadOnlyList<UpstreamDto>>>;

public sealed record ToggleUpstreamCommand(string Slug, bool Enabled) : IRequest<Result<UpstreamDto>>;

public sealed record DeleteUpstreamCommand(string Slug) : IRequest<Result>;

public sealed partial class UpsertUpstreamCommandValidator : AbstractValidator<UpsertUpstreamCommand>
{
    [GeneratedRegex(@"^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex SlugRegex();

    [GeneratedRegex(@"^[A-Za-z0-9\-_]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex HeaderNameRegex();

    public UpsertUpstreamCommandValidator()
    {
        RuleFor(x => x.Slug)
            .NotEmpty()
            .Matches(SlugRegex())
            .WithMessage("Slug must be 1-64 lowercase alphanumeric characters, '-' or '_', starting with a letter or digit.");

        RuleFor(x => x.DisplayName)
            .NotEmpty()
            .MaximumLength(120);

        RuleFor(x => x.Url)
            .NotEmpty()
            .MaximumLength(2048);

        RuleFor(x => x.AuthType)
            .Must(v => MuaraConstants.AuthTypes.All.Contains(v))
            .WithMessage("AuthType must be one of: none, bearer, custom_header.");

        RuleFor(x => x.AuthHeaderName)
            .NotEmpty()
            .Matches(HeaderNameRegex())
            .When(x => string.Equals(x.AuthType, MuaraConstants.AuthTypes.CustomHeader, StringComparison.Ordinal))
            .WithMessage("AuthHeaderName is required and must be a valid HTTP header name when AuthType is custom_header.");

        RuleFor(x => x.ToolPrefixMode)
            .Must(v => MuaraConstants.ToolPrefixModes.All.Contains(v))
            .WithMessage("ToolPrefixMode must be one of: none, prefix, auto.");

        RuleFor(x => x.DiscoveryTimeoutSec)
            .InclusiveBetween(1, MuaraConstants.MaxDiscoveryTimeoutSec);

        RuleFor(x => x.CallTimeoutSec)
            .InclusiveBetween(1, MuaraConstants.MaxCallTimeoutSec);
    }
}

public sealed class ToggleUpstreamCommandValidator : AbstractValidator<ToggleUpstreamCommand>
{
    public ToggleUpstreamCommandValidator()
    {
        RuleFor(x => x.Slug).NotEmpty().MaximumLength(64);
    }
}

public sealed class DeleteUpstreamCommandValidator : AbstractValidator<DeleteUpstreamCommand>
{
    public DeleteUpstreamCommandValidator()
    {
        RuleFor(x => x.Slug).NotEmpty().MaximumLength(64);
    }
}

public sealed class UpsertUpstreamHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    ISecretVault secretVault,
    IOptions<MuaraOptions> options,
    IToolCatalogAggregator? catalogAggregator = null,
    IUpstreamCircuitBreaker? circuitBreaker = null,
    IUpstreamProxyClient? proxyClient = null) : IRequestHandler<UpsertUpstreamCommand, Result<UpstreamDto>>
{
    public async Task<Result<UpstreamDto>> HandleAsync(UpsertUpstreamCommand request, CancellationToken ct = default)
    {
        var urlValidation = UpstreamUrlValidator.ValidateUrl(
            request.Url,
            options.Value.Security.AllowPrivateNetworkUpstreams);
        if (urlValidation.IsFailure)
        {
            return Result<UpstreamDto>.Failure(urlValidation.Error!);
        }

        var now = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);

        var entity = await db.Upstreams
            .FirstOrDefaultAsync(u => u.Slug == request.Slug, ct)
            .ConfigureAwait(false);

        var isNew = entity is null;
        var prevUrl = entity?.Url;
        var prevAuthType = entity?.AuthType;
        var prevAuthHeaderName = entity?.AuthHeaderName;
        var prevEnabled = entity?.Enabled ?? false;
        var prevHasSecret = entity?.EncryptedSecret is { Length: > 0 };

        var newUrl = urlValidation.Value!.AbsoluteUri;
        var newAuthHeaderName = string.Equals(request.AuthType, MuaraConstants.AuthTypes.CustomHeader, StringComparison.Ordinal)
            ? request.AuthHeaderName?.Trim()
            : null;
        var clearingSecret = request.ClearSecret ||
                             string.Equals(request.AuthType, MuaraConstants.AuthTypes.None, StringComparison.Ordinal);

        if (!isNew &&
            prevHasSecret &&
            string.IsNullOrEmpty(request.SecretPlaintext) &&
            !clearingSecret)
        {
            var originChanged = !IsSameOrigin(prevUrl!, urlValidation.Value!);
            var authTypeChanged = !string.Equals(prevAuthType, request.AuthType, StringComparison.Ordinal);
            var headerChanged = !string.Equals(prevAuthHeaderName?.Trim(), newAuthHeaderName, StringComparison.OrdinalIgnoreCase);

            if (originChanged || authTypeChanged || headerChanged)
            {
                return Result<UpstreamDto>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "Changing upstream origin, auth type, or auth header name requires providing a new secret or setting ClearSecret = true.");
            }
        }

        var upstreamId = entity?.Id ?? ("ups_" + Guid.NewGuid().ToString("N")[..12]);
        EncryptedSecretEnvelope? encrypted = null;
        if (!clearingSecret && !string.IsNullOrEmpty(request.SecretPlaintext))
        {
            var encResult = secretVault.Encrypt(
                request.SecretPlaintext,
                AesGcmSecretVault.BuildUpstreamSecretAad(upstreamId));
            if (encResult.IsFailure)
            {
                return Result<UpstreamDto>.Failure(encResult.Error!);
            }

            encrypted = encResult.Value;
        }

        if (entity is null)
        {
            entity = new UpstreamEntity
            {
                Id = upstreamId,
                Slug = request.Slug,
                CreatedUtc = now,
                HealthState = request.Enabled ? MuaraConstants.HealthStates.Unknown : MuaraConstants.HealthStates.Paused
            };
            db.Upstreams.Add(entity);
        }

        entity.DisplayName = request.DisplayName.Trim();
        entity.Url = newUrl;
        entity.Enabled = request.Enabled;
        entity.AuthType = request.AuthType;
        entity.AuthHeaderName = newAuthHeaderName;
        entity.ToolPrefixMode = request.ToolPrefixMode;
        entity.DiscoveryTimeoutSec = request.DiscoveryTimeoutSec;
        entity.CallTimeoutSec = request.CallTimeoutSec;
        entity.UpdatedUtc = now;

        if (!request.Enabled)
        {
            entity.HealthState = MuaraConstants.HealthStates.Paused;
        }
        else if (string.Equals(entity.HealthState, MuaraConstants.HealthStates.Paused, StringComparison.Ordinal))
        {
            entity.HealthState = MuaraConstants.HealthStates.Unknown;
        }

        if (clearingSecret)
        {
            entity.EncryptedSecret = null;
            entity.SecretNonce = null;
            entity.SecretTag = null;
        }
        else if (encrypted is not null)
        {
            entity.EncryptedSecret = encrypted.Ciphertext;
            entity.SecretNonce = encrypted.Nonce;
            entity.SecretTag = encrypted.Tag;
        }

        if (isNew && request.AttachToDefaultProfileOnCreate)
        {
            var defaultProfileExists = await db.Profiles
                .AsNoTracking()
                .AnyAsync(p => p.Id == MuaraConstants.DefaultProfileId, ct)
                .ConfigureAwait(false);

            if (defaultProfileExists)
            {
                db.ProfileUpstreams.Add(new ProfileUpstreamEntity
                {
                    ProfileId = MuaraConstants.DefaultProfileId,
                    UpstreamId = entity.Id,
                    Enabled = true
                });
            }
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);

        var secretChanged = (clearingSecret && prevHasSecret) || encrypted is not null;
        var configChanged = !isNew &&
                            (!string.Equals(prevUrl, entity.Url, StringComparison.Ordinal) ||
                             !string.Equals(prevAuthType, entity.AuthType, StringComparison.Ordinal) ||
                             !string.Equals(prevAuthHeaderName, entity.AuthHeaderName, StringComparison.OrdinalIgnoreCase) ||
                             secretChanged ||
                             prevEnabled != entity.Enabled);

        if (!request.Enabled)
        {
            circuitBreaker?.SetPaused(entity.Slug, paused: true);
            catalogAggregator?.EvictUpstream(entity.Slug);
            if (proxyClient is not null)
            {
                await proxyClient.InvalidateSessionAsync(entity.Slug, ct).ConfigureAwait(false);
            }
        }
        else if (configChanged)
        {
            if (!prevEnabled)
            {
                circuitBreaker?.SetPaused(entity.Slug, paused: false);
            }
            else
            {
                circuitBreaker?.Remove(entity.Slug);
            }

            catalogAggregator?.EvictUpstream(entity.Slug);
            if (proxyClient is not null)
            {
                await proxyClient.InvalidateSessionAsync(entity.Slug, ct).ConfigureAwait(false);
            }
        }

        var snapshot = circuitBreaker?.GetSnapshot(entity.Slug);
        return Result<UpstreamDto>.Success(UpstreamMapper.ToDto(entity, catalogAggregator?.GetDiscoveredToolCount(entity.Slug) ?? 0, snapshot));
    }

    private static bool IsSameOrigin(string existingUrl, Uri newUri)
    {
        if (!Uri.TryCreate(existingUrl, UriKind.Absolute, out var prevUri))
        {
            return false;
        }

        return string.Equals(prevUri.Scheme, newUri.Scheme, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(prevUri.IdnHost, newUri.IdnHost, StringComparison.OrdinalIgnoreCase) &&
               prevUri.Port == newUri.Port;
    }
}

public sealed class GetUpstreamsHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IUpstreamCircuitBreaker? circuitBreaker = null,
    IToolCatalogAggregator? catalogAggregator = null) : IRequestHandler<GetUpstreamsQuery, Result<IReadOnlyList<UpstreamDto>>>
{
    public async Task<Result<IReadOnlyList<UpstreamDto>>> HandleAsync(GetUpstreamsQuery request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var items = await db.Upstreams
            .AsNoTracking()
            .OrderBy(u => u.Slug)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var dtos = items.Select(entity =>
        {
            var snapshot = circuitBreaker?.GetSnapshot(entity.Slug);
            var toolCount = catalogAggregator?.GetDiscoveredToolCount(entity.Slug) ?? 0;
            return UpstreamMapper.ToDto(entity, toolCount, snapshot);
        }).ToList();

        return Result<IReadOnlyList<UpstreamDto>>.Success(dtos);
    }
}

public sealed class ToggleUpstreamHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IUpstreamCircuitBreaker? circuitBreaker = null,
    IToolCatalogAggregator? catalogAggregator = null) : IRequestHandler<ToggleUpstreamCommand, Result<UpstreamDto>>
{
    public async Task<Result<UpstreamDto>> HandleAsync(ToggleUpstreamCommand request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var entity = await db.Upstreams
            .FirstOrDefaultAsync(u => u.Slug == request.Slug, ct)
            .ConfigureAwait(false);

        if (entity is null)
        {
            return Result<UpstreamDto>.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"Upstream '{request.Slug}' was not found.");
        }

        entity.Enabled = request.Enabled;
        entity.HealthState = request.Enabled
            ? MuaraConstants.HealthStates.Unknown
            : MuaraConstants.HealthStates.Paused;
        entity.UpdatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);

        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        circuitBreaker?.SetPaused(entity.Slug, !request.Enabled);
        if (catalogAggregator is not null)
        {
            await catalogAggregator.RefreshUpstreamAsync(entity.Slug, ct).ConfigureAwait(false);
        }

        var snapshot = circuitBreaker?.GetSnapshot(entity.Slug);
        var toolCount = catalogAggregator?.GetDiscoveredToolCount(entity.Slug) ?? 0;
        return Result<UpstreamDto>.Success(UpstreamMapper.ToDto(entity, toolCount, snapshot));
    }
}

public sealed class DeleteUpstreamHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IUpstreamProxyClient? proxyClient = null,
    IUpstreamCircuitBreaker? circuitBreaker = null,
    IToolCatalogAggregator? catalogAggregator = null) : IRequestHandler<DeleteUpstreamCommand, Result>
{
    public async Task<Result> HandleAsync(DeleteUpstreamCommand request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var deleted = await db.Upstreams
            .Where(u => u.Slug == request.Slug)
            .ExecuteDeleteAsync(ct)
            .ConfigureAwait(false);

        if (deleted == 0)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"Upstream '{request.Slug}' was not found.");
        }

        if (proxyClient is not null)
        {
            await proxyClient.InvalidateSessionAsync(request.Slug, ct).ConfigureAwait(false);
        }

        catalogAggregator?.EvictUpstream(request.Slug);
        circuitBreaker?.Remove(request.Slug);

        return Result.Success();
    }
}

internal static class UpstreamMapper
{
    public static UpstreamDto ToDto(
        UpstreamEntity entity,
        int discoveredToolCount,
        CircuitBreakerSnapshot? liveSnapshot = null)
    {
        var healthState = !entity.Enabled
            ? MuaraConstants.HealthStates.Paused
            : liveSnapshot is not null && !string.Equals(liveSnapshot.HealthState, MuaraConstants.HealthStates.Unknown, StringComparison.Ordinal)
                ? liveSnapshot.HealthState
                : entity.HealthState;

        DateTimeOffset? lastChecked = liveSnapshot?.LastCheckedUtc;
        if (lastChecked is null &&
            DateTimeOffset.TryParse(entity.LastCheckedUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed))
        {
            lastChecked = parsed;
        }

        var lastError = liveSnapshot?.LastError ?? entity.LastError;

        return new UpstreamDto(
            entity.Id,
            entity.Slug,
            entity.DisplayName,
            entity.Url,
            entity.Enabled,
            entity.AuthType,
            entity.AuthHeaderName,
            entity.EncryptedSecret is { Length: > 0 },
            entity.ToolPrefixMode,
            entity.DiscoveryTimeoutSec,
            entity.CallTimeoutSec,
            healthState,
            lastChecked,
            lastError,
            discoveredToolCount);
    }
}
