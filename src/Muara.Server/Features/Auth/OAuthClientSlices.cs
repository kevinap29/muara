using System.Globalization;
using System.Text.Json;
using FluentValidation;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Core.Mediator;
using Muara.Server.Endpoints;
using Muara.Server.Security;

namespace Muara.Server.Features.Auth;

public sealed record OAuthClientDto(
    string ClientId,
    string ClientName,
    bool HasClientSecret,
    IReadOnlyList<string> RedirectUris,
    string? AllowedProfileSlug,
    DateTimeOffset CreatedUtc,
    DateTimeOffset? RevokedUtc,
    bool IsDynamic = false,
    string TokenEndpointAuthMethod = "none",
    DateTimeOffset? ExpiresUtc = null,
    IReadOnlyList<string>? GrantTypes = null);

public sealed record CreateOAuthClientResult(OAuthClientDto Client, string? ClientSecret);

public sealed record RotateOAuthClientSecretResult(string ClientId, string ClientSecret);

public sealed record CreateOAuthClientCommand(
    string ClientName,
    IReadOnlyList<string> RedirectUris,
    string? AllowedProfileSlug = null,
    bool Confidential = false,
    IReadOnlyList<string>? GrantTypes = null) : IRequest<Result<CreateOAuthClientResult>>;

public sealed record UpdateOAuthClientCommand(
    string ClientId,
    string ClientName,
    IReadOnlyList<string> RedirectUris,
    string? AllowedProfileSlug = null,
    IReadOnlyList<string>? GrantTypes = null) : IRequest<Result<OAuthClientDto>>;

public sealed record ListOAuthClientsQuery : IRequest<Result<IReadOnlyList<OAuthClientDto>>>;

public sealed record RotateOAuthClientSecretCommand(string ClientId) : IRequest<Result<RotateOAuthClientSecretResult>>;

public sealed record RevokeOAuthClientCommand(string ClientId) : IRequest<Result>;

public sealed record DeleteOAuthClientCommand(string ClientId) : IRequest<Result>;

public sealed class CreateOAuthClientCommandValidator : AbstractValidator<CreateOAuthClientCommand>
{
    public CreateOAuthClientCommandValidator()
    {
        RuleFor(x => x.ClientName)
            .NotEmpty()
            .MaximumLength(120);

        RuleFor(x => x.RedirectUris)
            .NotNull()
            .Must(uris => uris.Count is >= 1 and <= 20)
            .WithMessage("Provide between 1 and 20 redirect URIs.");

        RuleFor(x => x.AllowedProfileSlug)
            .MaximumLength(64)
            .When(x => !string.IsNullOrWhiteSpace(x.AllowedProfileSlug));
    }
}

public sealed class RotateOAuthClientSecretCommandValidator : AbstractValidator<RotateOAuthClientSecretCommand>
{
    public RotateOAuthClientSecretCommandValidator()
    {
        RuleFor(x => x.ClientId)
            .NotEmpty()
            .MaximumLength(128);
    }
}

public sealed class RevokeOAuthClientCommandValidator : AbstractValidator<RevokeOAuthClientCommand>
{
    public RevokeOAuthClientCommandValidator()
    {
        RuleFor(x => x.ClientId)
            .NotEmpty()
            .MaximumLength(128);
    }
}

public sealed class UpdateOAuthClientCommandValidator : AbstractValidator<UpdateOAuthClientCommand>
{
    public UpdateOAuthClientCommandValidator()
    {
        RuleFor(x => x.ClientId)
            .NotEmpty()
            .MaximumLength(128);

        RuleFor(x => x.ClientName)
            .NotEmpty()
            .MaximumLength(120);

        RuleFor(x => x.RedirectUris)
            .NotNull()
            .Must(uris => uris.Count is >= 1 and <= 20)
            .WithMessage("Provide between 1 and 20 redirect URIs.");

        RuleFor(x => x.AllowedProfileSlug)
            .MaximumLength(64)
            .When(x => !string.IsNullOrWhiteSpace(x.AllowedProfileSlug));
    }
}

public sealed class DeleteOAuthClientCommandValidator : AbstractValidator<DeleteOAuthClientCommand>
{
    public DeleteOAuthClientCommandValidator()
    {
        RuleFor(x => x.ClientId)
            .NotEmpty()
            .MaximumLength(128);
    }
}

public sealed class CreateOAuthClientHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IOptions<MuaraOptions> options,
    IGatewaySettingsProvider? settingsProvider = null) : IRequestHandler<CreateOAuthClientCommand, Result<CreateOAuthClientResult>>
{
    public async Task<Result<CreateOAuthClientResult>> HandleAsync(
        CreateOAuthClientCommand request,
        CancellationToken ct = default)
    {
        var allowedPatterns = settingsProvider?.Current.AllowedRedirectUriPatterns ?? options.Value.Auth.AllowedRedirectUriPatterns;
        var urisResult = OAuthClientJsonHelper.ValidateAndDeduplicateRedirectUris(
            request.RedirectUris,
            allowedPatterns);
        if (urisResult.IsFailure)
        {
            return Result<CreateOAuthClientResult>.Failure(urisResult.Error!);
        }

        var grantTypesResult = OAuthClientJsonHelper.ValidateAndNormalizeGrantTypes(
            request.GrantTypes,
            OAuthClientJsonHelper.DefaultGrantTypes);
        if (grantTypesResult.IsFailure)
        {
            return Result<CreateOAuthClientResult>.Failure(grantTypesResult.Error!);
        }

        var validatedUris = urisResult.Value!;
        var validatedGrants = grantTypesResult.Value!;

        var allowedProfileSlug = string.IsNullOrWhiteSpace(request.AllowedProfileSlug)
            ? null
            : request.AllowedProfileSlug.Trim();

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        if (allowedProfileSlug is not null)
        {
            var profileExists = await db.Profiles
                .AsNoTracking()
                .AnyAsync(p => p.Slug == allowedProfileSlug, ct)
                .ConfigureAwait(false);

            if (!profileExists)
            {
                return Result<CreateOAuthClientResult>.Failure(
                    MuaraConstants.ErrorCodes.ProfileNotFound,
                    $"Profile '{allowedProfileSlug}' was not found.");
            }
        }

        var now = DateTimeOffset.UtcNow;
        var plaintextSecret = request.Confidential ? TokenCrypto.GenerateClientSecret() : null;
        var entity = new OAuthClientEntity
        {
            ClientId = TokenCrypto.GenerateClientId(),
            ClientName = request.ClientName.Trim(),
            ClientSecretHash = plaintextSecret is null ? null : TokenCrypto.ComputeSha256Hex(plaintextSecret),
            RedirectUrisJson = JsonSerializer.Serialize(validatedUris),
            GrantTypesJson = JsonSerializer.Serialize(validatedGrants),
            AllowedProfileSlug = allowedProfileSlug,
            IsDynamic = false,
            TokenEndpointAuthMethod = request.Confidential ? "client_secret_post" : "none",
            ExpiresUtc = null,
            ClientIpHash = null,
            CreatedUtc = now.ToString("O", CultureInfo.InvariantCulture),
            RevokedUtc = null
        };

        db.OAuthClients.Add(entity);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        var dto = new OAuthClientDto(
            entity.ClientId,
            entity.ClientName,
            entity.ClientSecretHash is not null,
            validatedUris,
            entity.AllowedProfileSlug,
            now,
            null,
            entity.IsDynamic,
            entity.TokenEndpointAuthMethod,
            null,
            validatedGrants);

        return Result<CreateOAuthClientResult>.Success(new CreateOAuthClientResult(dto, plaintextSecret));
    }
}

public sealed class ListOAuthClientsHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<ListOAuthClientsQuery, Result<IReadOnlyList<OAuthClientDto>>>
{
    private const int MaxReturnedClients = 500;

    public async Task<Result<IReadOnlyList<OAuthClientDto>>> HandleAsync(
        ListOAuthClientsQuery request,
        CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var items = await db.OAuthClients
            .AsNoTracking()
            .OrderByDescending(c => c.CreatedUtc)
            .ThenBy(c => c.ClientId)
            .Take(MaxReturnedClients)
            .Select(c => new
            {
                c.ClientId,
                c.ClientName,
                HasClientSecret = c.ClientSecretHash != null,
                c.RedirectUrisJson,
                c.GrantTypesJson,
                c.AllowedProfileSlug,
                c.IsDynamic,
                c.TokenEndpointAuthMethod,
                c.ExpiresUtc,
                c.CreatedUtc,
                c.RevokedUtc
            })
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var dtos = items.Select(c => new OAuthClientDto(
            c.ClientId,
            c.ClientName,
            c.HasClientSecret,
            OAuthClientJsonHelper.DeserializeRedirectUris(c.RedirectUrisJson),
            c.AllowedProfileSlug,
            ParseRequiredUtc(c.CreatedUtc),
            ParseNullableUtc(c.RevokedUtc),
            c.IsDynamic,
            c.TokenEndpointAuthMethod,
            ParseNullableUtc(c.ExpiresUtc),
            OAuthClientJsonHelper.DeserializeGrantTypes(c.GrantTypesJson))).ToList();

        return Result<IReadOnlyList<OAuthClientDto>>.Success(dtos);
    }

    private static DateTimeOffset? ParseNullableUtc(string? raw) =>
        DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto)
            ? dto.ToUniversalTime()
            : null;

    private static DateTimeOffset ParseRequiredUtc(string raw) =>
        DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto)
            ? dto.ToUniversalTime()
            : DateTimeOffset.UnixEpoch;
}

public sealed class RotateOAuthClientSecretHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<RotateOAuthClientSecretCommand, Result<RotateOAuthClientSecretResult>>
{
    public async Task<Result<RotateOAuthClientSecretResult>> HandleAsync(
        RotateOAuthClientSecretCommand request,
        CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var existing = await db.OAuthClients
            .AsNoTracking()
            .Where(c => c.ClientId == request.ClientId)
            .Select(c => new { c.ClientId, c.RevokedUtc, HasClientSecret = c.ClientSecretHash != null })
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);

        if (existing is null)
        {
            return Result<RotateOAuthClientSecretResult>.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"OAuth client '{request.ClientId}' was not found.");
        }

        if (existing.RevokedUtc is not null)
        {
            return Result<RotateOAuthClientSecretResult>.Failure(
                MuaraConstants.ErrorCodes.Conflict,
                $"OAuth client '{request.ClientId}' is revoked.");
        }

        if (!existing.HasClientSecret)
        {
            return Result<RotateOAuthClientSecretResult>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Cannot rotate secret for a public OAuth client.");
        }

        var plaintextSecret = TokenCrypto.GenerateClientSecret();
        var secretHash = TokenCrypto.ComputeSha256Hex(plaintextSecret);

        var updated = await db.OAuthClients
            .Where(c => c.ClientId == request.ClientId && c.RevokedUtc == null && c.ClientSecretHash != null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(c => c.ClientSecretHash, secretHash),
                ct)
            .ConfigureAwait(false);

        if (updated == 0)
        {
            return Result<RotateOAuthClientSecretResult>.Failure(
                MuaraConstants.ErrorCodes.Conflict,
                $"OAuth client '{request.ClientId}' could not be updated.");
        }

        return Result<RotateOAuthClientSecretResult>.Success(
            new RotateOAuthClientSecretResult(request.ClientId, plaintextSecret));
    }
}

public sealed class RevokeOAuthClientHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<RevokeOAuthClientCommand, Result>
{
    public async Task<Result> HandleAsync(RevokeOAuthClientCommand request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);

        var exists = await db.OAuthClients
            .AsNoTracking()
            .AnyAsync(c => c.ClientId == request.ClientId, ct)
            .ConfigureAwait(false);

        if (!exists)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"OAuth client '{request.ClientId}' was not found.");
        }

        var now = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);

        await db.OAuthClients
            .Where(c => c.ClientId == request.ClientId && c.RevokedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(c => c.RevokedUtc, now),
                ct)
            .ConfigureAwait(false);

        await db.OAuthTokens
            .Where(t => t.ClientId == request.ClientId && t.RevokedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(t => t.RevokedUtc, now),
                ct)
            .ConfigureAwait(false);

        await db.OAuthAuthCodes
            .Where(c => c.ClientId == request.ClientId && c.ConsumedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(c => c.ConsumedUtc, now),
                ct)
            .ConfigureAwait(false);

        await tx.CommitAsync(ct).ConfigureAwait(false);
        return Result.Success();
    }
}

public sealed class UpdateOAuthClientHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IOptions<MuaraOptions> options,
    IGatewaySettingsProvider? settingsProvider = null) : IRequestHandler<UpdateOAuthClientCommand, Result<OAuthClientDto>>
{
    public async Task<Result<OAuthClientDto>> HandleAsync(
        UpdateOAuthClientCommand request,
        CancellationToken ct = default)
    {
        var allowedPatterns = settingsProvider?.Current.AllowedRedirectUriPatterns ?? options.Value.Auth.AllowedRedirectUriPatterns;
        var urisResult = OAuthClientJsonHelper.ValidateAndDeduplicateRedirectUris(
            request.RedirectUris,
            allowedPatterns);
        if (urisResult.IsFailure)
        {
            return Result<OAuthClientDto>.Failure(urisResult.Error!);
        }

        var validatedUris = urisResult.Value!;
        var allowedProfileSlug = string.IsNullOrWhiteSpace(request.AllowedProfileSlug)
            ? null
            : request.AllowedProfileSlug.Trim();
        var clientName = request.ClientName.Trim();

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var existing = await db.OAuthClients
            .AsNoTracking()
            .Where(c => c.ClientId == request.ClientId)
            .Select(c => new
            {
                c.ClientId,
                HasClientSecret = c.ClientSecretHash != null,
                c.GrantTypesJson,
                c.IsDynamic,
                c.TokenEndpointAuthMethod,
                c.ExpiresUtc,
                c.CreatedUtc,
                c.RevokedUtc
            })
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);

        if (existing is null)
        {
            return Result<OAuthClientDto>.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"OAuth client '{request.ClientId}' was not found.");
        }

        if (existing.RevokedUtc is not null)
        {
            return Result<OAuthClientDto>.Failure(
                MuaraConstants.ErrorCodes.Conflict,
                $"OAuth client '{request.ClientId}' is revoked.");
        }

        if (existing.IsDynamic)
        {
            return Result<OAuthClientDto>.Failure(
                MuaraConstants.ErrorCodes.Conflict,
                "Dynamic OAuth clients cannot be modified.");
        }

        if (allowedProfileSlug is not null)
        {
            var profileExists = await db.Profiles
                .AsNoTracking()
                .AnyAsync(p => p.Slug == allowedProfileSlug, ct)
                .ConfigureAwait(false);

            if (!profileExists)
            {
                return Result<OAuthClientDto>.Failure(
                    MuaraConstants.ErrorCodes.ProfileNotFound,
                    $"Profile '{allowedProfileSlug}' was not found.");
            }
        }

        var existingGrants = OAuthClientJsonHelper.DeserializeGrantTypes(existing.GrantTypesJson);
        var grantTypesResult = OAuthClientJsonHelper.ValidateAndNormalizeGrantTypes(
            request.GrantTypes,
            existingGrants);
        if (grantTypesResult.IsFailure)
        {
            return Result<OAuthClientDto>.Failure(grantTypesResult.Error!);
        }

        var validatedGrants = grantTypesResult.Value!;
        var grantTypesJson = JsonSerializer.Serialize(validatedGrants);
        var redirectUrisJson = JsonSerializer.Serialize(validatedUris);
        var updated = await db.OAuthClients
            .Where(c => c.ClientId == request.ClientId && c.RevokedUtc == null && !c.IsDynamic)
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(c => c.ClientName, clientName)
                    .SetProperty(c => c.RedirectUrisJson, redirectUrisJson)
                    .SetProperty(c => c.GrantTypesJson, grantTypesJson)
                    .SetProperty(c => c.AllowedProfileSlug, allowedProfileSlug),
                ct)
            .ConfigureAwait(false);

        if (updated == 0)
        {
            return Result<OAuthClientDto>.Failure(
                MuaraConstants.ErrorCodes.Conflict,
                $"OAuth client '{request.ClientId}' could not be updated.");
        }

        var createdUtc = DateTimeOffset.TryParse(
            existing.CreatedUtc,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out var parsedCreated)
            ? parsedCreated.ToUniversalTime()
            : DateTimeOffset.UnixEpoch;

        DateTimeOffset? expiresUtc = DateTimeOffset.TryParse(
            existing.ExpiresUtc,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out var parsedExpires)
            ? parsedExpires.ToUniversalTime()
            : null;

        return Result<OAuthClientDto>.Success(new OAuthClientDto(
            existing.ClientId,
            clientName,
            existing.HasClientSecret,
            validatedUris,
            allowedProfileSlug,
            createdUtc,
            RevokedUtc: null,
            existing.IsDynamic,
            existing.TokenEndpointAuthMethod,
            expiresUtc,
            validatedGrants));
    }
}

public sealed class DeleteOAuthClientHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<DeleteOAuthClientCommand, Result>
{
    public async Task<Result> HandleAsync(DeleteOAuthClientCommand request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var existing = await db.OAuthClients
            .AsNoTracking()
            .Where(c => c.ClientId == request.ClientId)
            .Select(c => new { c.ClientId, c.RevokedUtc, c.IsDynamic, c.ExpiresUtc })
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);

        if (existing is null)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"OAuth client '{request.ClientId}' was not found.");
        }

        var nowUtc = DateTimeOffset.UtcNow;
        var canDelete = existing.RevokedUtc is not null ||
                        (existing.IsDynamic && OAuthEndpoints.IsExpiredUtc(existing.ExpiresUtc, nowUtc));
        if (!canDelete)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.Conflict,
                "Active OAuth clients must be revoked or expired before deletion.");
        }

        var deleted = await db.OAuthClients
            .Where(c => c.ClientId == request.ClientId &&
                        c.RevokedUtc == existing.RevokedUtc &&
                        c.IsDynamic == existing.IsDynamic &&
                        c.ExpiresUtc == existing.ExpiresUtc)
            .ExecuteDeleteAsync(ct)
            .ConfigureAwait(false);

        if (deleted == 0)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"OAuth client '{request.ClientId}' was not found.");
        }

        return Result.Success();
    }
}

public static class OAuthClientJsonHelper
{
    public static readonly IReadOnlyList<string> DefaultGrantTypes = ["authorization_code", "refresh_token"];
    private static readonly IReadOnlyList<string> FailClosedGrantTypes = ["authorization_code"];

    public static readonly IReadOnlySet<string> AllowedGrantTypes = new HashSet<string>(StringComparer.Ordinal)
    {
        "authorization_code",
        "refresh_token"
    };

    public static Result<IReadOnlyList<string>> ValidateAndNormalizeGrantTypes(
        IReadOnlyList<string>? grantTypes,
        IReadOnlyList<string> defaultIfNull)
    {
        if (grantTypes is null)
        {
            return Result<IReadOnlyList<string>>.Success(defaultIfNull);
        }

        if (grantTypes.Count == 0 || grantTypes.Count > 8)
        {
            return Result<IReadOnlyList<string>>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "grantTypes must contain 'authorization_code' and optionally 'refresh_token'.");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in grantTypes)
        {
            var trimmed = raw?.Trim() ?? string.Empty;
            if (trimmed.Length == 0 || !AllowedGrantTypes.Contains(trimmed))
            {
                return Result<IReadOnlyList<string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "grantTypes may only contain 'authorization_code' and 'refresh_token'.");
            }

            seen.Add(trimmed);
        }

        if (!seen.Contains("authorization_code"))
        {
            return Result<IReadOnlyList<string>>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "grantTypes must include 'authorization_code'.");
        }

        var normalized = seen.Contains("refresh_token")
            ? new[] { "authorization_code", "refresh_token" }
            : new[] { "authorization_code" };

        return Result<IReadOnlyList<string>>.Success(normalized);
    }

    public static IReadOnlyList<string> DeserializeGrantTypes(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return FailClosedGrantTypes;
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<List<string>>(json);
            if (parsed is null || parsed.Count == 0)
            {
                return FailClosedGrantTypes;
            }

            var hasAuthCode = false;
            var hasRefreshToken = false;
            foreach (var raw in parsed)
            {
                if (string.Equals(raw, "authorization_code", StringComparison.Ordinal))
                {
                    hasAuthCode = true;
                }
                else if (string.Equals(raw, "refresh_token", StringComparison.Ordinal))
                {
                    hasRefreshToken = true;
                }
            }

            if (!hasAuthCode)
            {
                return FailClosedGrantTypes;
            }

            return hasRefreshToken ? DefaultGrantTypes : FailClosedGrantTypes;
        }
        catch (JsonException)
        {
            return FailClosedGrantTypes;
        }
    }

    public static bool HasRefreshTokenGrant(string? grantTypesJson) =>
        DeserializeGrantTypes(grantTypesJson).Contains("refresh_token", StringComparer.Ordinal);

    public static Result<IReadOnlyList<string>> ValidateAndDeduplicateRedirectUris(
        IReadOnlyList<string> redirectUris,
        IReadOnlyList<string> allowedPatterns)
    {
        var validatedUris = new List<string>(redirectUris.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var rawUri in redirectUris)
        {
            var trimmed = rawUri?.Trim() ?? string.Empty;
            if (!RedirectUriValidator.TryValidateRedirectUri(trimmed, allowedPatterns, out _, out var validationError))
            {
                return Result<IReadOnlyList<string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    validationError ?? "Redirect URI is invalid.");
            }

            if (seen.Add(trimmed))
            {
                validatedUris.Add(trimmed);
            }
        }

        if (validatedUris.Count == 0)
        {
            return Result<IReadOnlyList<string>>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "At least one valid redirect URI is required.");
        }

        return Result<IReadOnlyList<string>>.Success(validatedUris);
    }

    public static IReadOnlyList<string> DeserializeRedirectUris(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<string>>(json) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}

/// <summary>
/// Bootstraps a single default public PKCE S256 client with an empty redirect URI list
/// when <c>oauth_clients</c> is empty. Fail-closed until operators register exact redirect URIs.
/// Never prints secrets to stdout or logs.
/// </summary>
public static class OAuthClientBootstrap
{
    public static async Task EnsureDefaultClientAsync(
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(dbContextFactory);

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var hasAny = await db.OAuthClients.AsNoTracking().AnyAsync(ct).ConfigureAwait(false);
        if (hasAny)
        {
            return;
        }

        db.OAuthClients.Add(new OAuthClientEntity
        {
            ClientId = TokenCrypto.GenerateClientId(),
            ClientName = ServerConstants.DefaultOAuthClientName,
            ClientSecretHash = null,
            RedirectUrisJson = "[]",
            GrantTypesJson = JsonSerializer.Serialize(OAuthClientJsonHelper.DefaultGrantTypes),
            AllowedProfileSlug = null,
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            RevokedUtc = null
        });

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
    }
}
