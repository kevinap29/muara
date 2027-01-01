using System.Globalization;
using System.Text.RegularExpressions;
using FluentValidation;
using Microsoft.EntityFrameworkCore;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Core.Mediator;
using Muara.Server.Endpoints;
using Muara.Server.Security;

namespace Muara.Server.Features.Auth;

public sealed record PatDto(
    string Id,
    string Name,
    string TokenPrefix,
    string? ProfileSlug,
    DateTimeOffset? ExpiresUtc,
    DateTimeOffset? RevokedUtc,
    DateTimeOffset? LastUsedUtc,
    DateTimeOffset CreatedUtc);

public sealed record CreatePatResult(PatDto Pat, string PlaintextToken);

public sealed record CreatePatCommand(
    string Name,
    string? ProfileSlug = null,
    DateTimeOffset? ExpiresUtc = null) : IRequest<Result<CreatePatResult>>;

public sealed record ListPatsQuery : IRequest<Result<IReadOnlyList<PatDto>>>;

public sealed record RevokePatCommand(string Id) : IRequest<Result>;

public sealed record DeletePatCommand(string Id) : IRequest<Result>;

public sealed partial class CreatePatCommandValidator : AbstractValidator<CreatePatCommand>
{
    [GeneratedRegex(@"^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex SlugRegex();

    public CreatePatCommandValidator()
    {
        RuleFor(x => x.Name)
            .NotEmpty()
            .MaximumLength(120);

        RuleFor(x => x.ProfileSlug)
            .Matches(SlugRegex())
            .When(x => !string.IsNullOrWhiteSpace(x.ProfileSlug))
            .WithMessage("ProfileSlug must be 1-64 lowercase alphanumeric characters, '-' or '_'.");

        RuleFor(x => x.ExpiresUtc)
            .Must(exp => exp!.Value > DateTimeOffset.UtcNow)
            .When(x => x.ExpiresUtc.HasValue)
            .WithMessage("ExpiresUtc must be in the future.");
    }
}

public sealed class RevokePatCommandValidator : AbstractValidator<RevokePatCommand>
{
    public RevokePatCommandValidator()
    {
        RuleFor(x => x.Id)
            .NotEmpty()
            .MaximumLength(64);
    }
}

public sealed class DeletePatCommandValidator : AbstractValidator<DeletePatCommand>
{
    public DeletePatCommandValidator()
    {
        RuleFor(x => x.Id)
            .NotEmpty()
            .MaximumLength(64);
    }
}

public sealed class CreatePatHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<CreatePatCommand, Result<CreatePatResult>>
{
    public async Task<Result<CreatePatResult>> HandleAsync(CreatePatCommand request, CancellationToken ct = default)
    {
        var profileSlug = string.IsNullOrWhiteSpace(request.ProfileSlug) ? null : request.ProfileSlug.Trim();
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);

        if (profileSlug is not null)
        {
            var profileExists = await db.Profiles
                .AsNoTracking()
                .AnyAsync(p => p.Slug == profileSlug, ct)
                .ConfigureAwait(false);

            if (!profileExists)
            {
                return Result<CreatePatResult>.Failure(
                    MuaraConstants.ErrorCodes.ProfileNotFound,
                    $"Profile '{profileSlug}' was not found.");
            }
        }

        var now = DateTimeOffset.UtcNow;
        var expiresUtc = request.ExpiresUtc?.ToUniversalTime();
        var plaintext = TokenCrypto.GeneratePat();

        var entity = new PatEntity
        {
            Id = "pat_" + Guid.NewGuid().ToString("N")[..12],
            Name = request.Name.Trim(),
            TokenPrefix = TokenCrypto.ExtractTokenPrefix(plaintext),
            TokenHash = TokenCrypto.ComputeSha256Hex(plaintext),
            ProfileSlug = profileSlug,
            ExpiresUtc = expiresUtc?.ToString("O", CultureInfo.InvariantCulture),
            RevokedUtc = null,
            LastUsedUtc = null,
            CreatedUtc = now.ToString("O", CultureInfo.InvariantCulture)
        };

        db.Pats.Add(entity);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        var dto = new PatDto(
            entity.Id,
            entity.Name,
            entity.TokenPrefix,
            entity.ProfileSlug,
            expiresUtc,
            null,
            null,
            now);

        return Result<CreatePatResult>.Success(new CreatePatResult(dto, plaintext));
    }
}

public sealed class ListPatsHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<ListPatsQuery, Result<IReadOnlyList<PatDto>>>
{
    private const int MaxReturnedPats = 500;

    public async Task<Result<IReadOnlyList<PatDto>>> HandleAsync(ListPatsQuery request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var items = await db.Pats
            .AsNoTracking()
            .OrderByDescending(p => p.CreatedUtc)
            .ThenBy(p => p.Id)
            .Take(MaxReturnedPats)
            .Select(p => new
            {
                p.Id,
                p.Name,
                p.TokenPrefix,
                p.ProfileSlug,
                p.ExpiresUtc,
                p.RevokedUtc,
                p.LastUsedUtc,
                p.CreatedUtc
            })
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var dtos = items.Select(p => new PatDto(
            p.Id,
            p.Name,
            p.TokenPrefix,
            p.ProfileSlug,
            ParseNullableUtc(p.ExpiresUtc),
            ParseNullableUtc(p.RevokedUtc),
            ParseNullableUtc(p.LastUsedUtc),
            ParseRequiredUtc(p.CreatedUtc))).ToList();

        return Result<IReadOnlyList<PatDto>>.Success(dtos);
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

public sealed class RevokePatHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<RevokePatCommand, Result>
{
    public async Task<Result> HandleAsync(RevokePatCommand request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var exists = await db.Pats
            .AsNoTracking()
            .AnyAsync(p => p.Id == request.Id, ct)
            .ConfigureAwait(false);

        if (!exists)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"PAT '{request.Id}' was not found.");
        }

        var now = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        await db.Pats
            .Where(p => p.Id == request.Id && p.RevokedUtc == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(p => p.RevokedUtc, now),
                ct)
            .ConfigureAwait(false);

        return Result.Success();
    }
}

public sealed class DeletePatHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<DeletePatCommand, Result>
{
    public async Task<Result> HandleAsync(DeletePatCommand request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var existing = await db.Pats
            .AsNoTracking()
            .Where(p => p.Id == request.Id)
            .Select(p => new { p.Id, p.RevokedUtc, p.ExpiresUtc })
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);

        if (existing is null)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"PAT '{request.Id}' was not found.");
        }

        var nowUtc = DateTimeOffset.UtcNow;
        var canDelete = existing.RevokedUtc is not null || OAuthEndpoints.IsExpiredUtc(existing.ExpiresUtc, nowUtc);
        if (!canDelete)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.Conflict,
                "Active PATs must be revoked or expired before deletion.");
        }

        var deleted = await db.Pats
            .Where(p => p.Id == request.Id && p.RevokedUtc == existing.RevokedUtc && p.ExpiresUtc == existing.ExpiresUtc)
            .ExecuteDeleteAsync(ct)
            .ConfigureAwait(false);

        if (deleted == 0)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"PAT '{request.Id}' was not found.");
        }

        return Result.Success();
    }
}
