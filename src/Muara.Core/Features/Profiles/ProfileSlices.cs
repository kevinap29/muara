using System.Globalization;
using System.Text.RegularExpressions;
using FluentValidation;
using Microsoft.EntityFrameworkCore;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Mediator;

namespace Muara.Core.Features.Profiles;

public sealed record UpsertProfileCommand(
    string Slug,
    string DisplayName,
    string? Description,
    IReadOnlyList<string> UpstreamSlugs) : IRequest<Result<ProfileDto>>;

public sealed record GetProfilesQuery : IRequest<Result<IReadOnlyList<ProfileDto>>>;

public sealed record DeleteProfileCommand(string Slug) : IRequest<Result>;

public sealed partial class UpsertProfileCommandValidator : AbstractValidator<UpsertProfileCommand>
{
    [GeneratedRegex(@"^[a-z0-9][a-z0-9_-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex SlugRegex();

    public UpsertProfileCommandValidator()
    {
        RuleFor(x => x.Slug)
            .NotEmpty()
            .Matches(SlugRegex())
            .WithMessage("Profile slug must be 1-64 lowercase alphanumeric characters, '-' or '_', starting with a letter or digit.");

        RuleFor(x => x.DisplayName)
            .NotEmpty()
            .MaximumLength(120);

        RuleFor(x => x.Description)
            .MaximumLength(500);

        RuleFor(x => x.UpstreamSlugs)
            .NotNull();
    }
}

public sealed class DeleteProfileCommandValidator : AbstractValidator<DeleteProfileCommand>
{
    public DeleteProfileCommandValidator()
    {
        RuleFor(x => x.Slug)
            .NotEmpty()
            .NotEqual(MuaraConstants.DefaultProfileSlug)
            .WithMessage("The default profile cannot be deleted.");
    }
}

public sealed class UpsertProfileHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IToolCatalogAggregator? catalogAggregator = null) : IRequestHandler<UpsertProfileCommand, Result<ProfileDto>>
{
    public async Task<Result<ProfileDto>> HandleAsync(UpsertProfileCommand request, CancellationToken ct = default)
    {
        var requestedSlugs = request.UpstreamSlugs
            .Select(s => s.Trim())
            .Where(s => !string.IsNullOrEmpty(s))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using var tx = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);

        var matchedUpstreams = requestedSlugs.Count == 0
            ? []
            : await db.Upstreams
                .AsNoTracking()
                .Where(u => requestedSlugs.Contains(u.Slug))
                .Select(u => new { u.Id, u.Slug, u.Enabled })
                .ToListAsync(ct)
                .ConfigureAwait(false);

        var foundSlugSet = matchedUpstreams.Select(u => u.Slug).ToHashSet(StringComparer.Ordinal);
        var missing = requestedSlugs.Where(s => !foundSlugSet.Contains(s)).ToList();
        if (missing.Count > 0)
        {
            return Result<ProfileDto>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Unknown upstream slug(s): {string.Join(", ", missing)}.");
        }

        var now = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        var profile = await db.Profiles
            .Include(p => p.ProfileUpstreams)
            .FirstOrDefaultAsync(p => p.Slug == request.Slug, ct)
            .ConfigureAwait(false);

        if (profile is null)
        {
            profile = new ProfileEntity
            {
                Id = "prof_" + Guid.NewGuid().ToString("N")[..12],
                Slug = request.Slug,
                IsDefault = string.Equals(request.Slug, MuaraConstants.DefaultProfileSlug, StringComparison.Ordinal),
                CreatedUtc = now
            };
            db.Profiles.Add(profile);
        }

        profile.DisplayName = request.DisplayName.Trim();
        profile.Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim();
        profile.UpdatedUtc = now;

        var matchedIdSet = matchedUpstreams.Select(u => u.Id).ToHashSet(StringComparer.Ordinal);
        profile.ProfileUpstreams.RemoveAll(pu => !matchedIdSet.Contains(pu.UpstreamId));

        var existingByUpstreamId = profile.ProfileUpstreams
            .ToDictionary(pu => pu.UpstreamId, StringComparer.Ordinal);

        foreach (var upstream in matchedUpstreams)
        {
            if (existingByUpstreamId.TryGetValue(upstream.Id, out var existing))
            {
                existing.Enabled = true;
            }
            else
            {
                profile.ProfileUpstreams.Add(new ProfileUpstreamEntity
                {
                    ProfileId = profile.Id,
                    UpstreamId = upstream.Id,
                    Enabled = true
                });
            }
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);

        var orderedSlugs = matchedUpstreams.Select(u => u.Slug).OrderBy(s => s, StringComparer.Ordinal).ToList();
        var activeToolCount = matchedUpstreams
            .Where(u => u.Enabled)
            .Sum(u => catalogAggregator?.GetDiscoveredToolCount(u.Slug) ?? 0);

        return Result<ProfileDto>.Success(new ProfileDto(
            profile.Id,
            profile.Slug,
            profile.DisplayName,
            profile.IsDefault,
            profile.Description,
            profile.IsDefault ? "/mcp" : $"/mcp/{profile.Slug}",
            orderedSlugs,
            activeToolCount));
    }
}

public sealed class GetProfilesHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IToolCatalogAggregator? catalogAggregator = null) : IRequestHandler<GetProfilesQuery, Result<IReadOnlyList<ProfileDto>>>
{
    public async Task<Result<IReadOnlyList<ProfileDto>>> HandleAsync(GetProfilesQuery request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var profiles = await db.Profiles
            .AsNoTracking()
            .Include(p => p.ProfileUpstreams)
            .ThenInclude(pu => pu.Upstream)
            .OrderByDescending(p => p.IsDefault)
            .ThenBy(p => p.Slug)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var dtos = profiles.Select(p =>
        {
            var attached = p.ProfileUpstreams
                .Where(pu => pu.Enabled)
                .Select(pu => pu.Upstream)
                .OrderBy(u => u.Slug, StringComparer.Ordinal)
                .ToList();

            var slugs = attached.Select(u => u.Slug).ToList();
            var toolCount = attached
                .Where(u => u.Enabled)
                .Sum(u => catalogAggregator?.GetDiscoveredToolCount(u.Slug) ?? 0);
            return new ProfileDto(
                p.Id,
                p.Slug,
                p.DisplayName,
                p.IsDefault,
                p.Description,
                p.IsDefault ? "/mcp" : $"/mcp/{p.Slug}",
                slugs,
                toolCount);
        }).ToList();

        return Result<IReadOnlyList<ProfileDto>>.Success(dtos);
    }
}

public sealed class DeleteProfileHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<DeleteProfileCommand, Result>
{
    public async Task<Result> HandleAsync(DeleteProfileCommand request, CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var deleted = await db.Profiles
            .Where(p => p.Slug == request.Slug && !p.IsDefault)
            .ExecuteDeleteAsync(ct)
            .ConfigureAwait(false);

        if (deleted == 0)
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.NotFound,
                $"Profile '{request.Slug}' was not found or cannot be deleted.");
        }

        return Result.Success();
    }
}
