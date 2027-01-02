using System.Globalization;
using FluentValidation;
using Microsoft.EntityFrameworkCore;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Core.Mediator;

namespace Muara.Server.Features.Audit;

public sealed record AuditLogDto(
    string Id,
    DateTimeOffset TimestampUtc,
    string RequestId,
    string ActorType,
    string? ProfileSlug,
    string? UpstreamSlug,
    string? ToolName,
    string Decision,
    string? ErrorCode,
    long DurationMs,
    string Summary,
    string? TransportType = null,
    string? ClientId = null,
    string? ActorName = null);

public sealed record GetAuditLogsQuery(
    int Limit = 50,
    DateTimeOffset? BeforeUtc = null,
    string? UpstreamSlug = null,
    string? ProfileSlug = null,
    string? Decision = null,
    string? Search = null) : IRequest<Result<IReadOnlyList<AuditLogDto>>>;

public sealed class GetAuditLogsQueryValidator : AbstractValidator<GetAuditLogsQuery>
{
    public GetAuditLogsQueryValidator()
    {
        RuleFor(x => x.Limit).InclusiveBetween(1, 200);
        RuleFor(x => x.UpstreamSlug).MaximumLength(64).When(x => x.UpstreamSlug is not null);
        RuleFor(x => x.ProfileSlug).MaximumLength(64).When(x => x.ProfileSlug is not null);
        RuleFor(x => x.Decision).MaximumLength(16).When(x => x.Decision is not null);
        RuleFor(x => x.Search).MaximumLength(128).When(x => x.Search is not null);
    }
}

public sealed class GetAuditLogsHandler(
    IDbContextFactory<MuaraDbContext> dbContextFactory) : IRequestHandler<GetAuditLogsQuery, Result<IReadOnlyList<AuditLogDto>>>
{
    private const int MaxCursorScanPages = 10;

    public async Task<Result<IReadOnlyList<AuditLogDto>>> HandleAsync(
        GetAuditLogsQuery request,
        CancellationToken ct = default)
    {
        await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var query = db.AuditLogs.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(request.UpstreamSlug))
        {
            var upstreamSlug = request.UpstreamSlug.Trim();
            query = query.Where(a => a.UpstreamSlug == upstreamSlug);
        }

        if (!string.IsNullOrWhiteSpace(request.ProfileSlug))
        {
            var profileSlug = request.ProfileSlug.Trim();
            query = query.Where(a => a.ProfileSlug == profileSlug);
        }

        if (!string.IsNullOrWhiteSpace(request.Decision))
        {
            var decision = request.Decision.Trim();
            query = query.Where(a => a.Decision == decision);
        }

        if (!string.IsNullOrWhiteSpace(request.Search))
        {
            var escaped = request.Search.Trim()
                .Replace("\\", "\\\\", StringComparison.Ordinal)
                .Replace("%", "\\%", StringComparison.Ordinal)
                .Replace("_", "\\_", StringComparison.Ordinal);
            var pattern = $"%{escaped}%";
            query = query.Where(a =>
                (a.ClientId != null && EF.Functions.Like(a.ClientId, pattern, "\\")) ||
                (a.ActorName != null && EF.Functions.Like(a.ActorName, pattern, "\\")));
        }

        query = query
            .OrderByDescending(a => a.TimestampUtc)
            .ThenByDescending(a => a.Id);

        if (!request.BeforeUtc.HasValue)
        {
            var rows = await query
                .Take(request.Limit)
                .ToListAsync(ct)
                .ConfigureAwait(false);

            return Result<IReadOnlyList<AuditLogDto>>.Success(rows.Select(ToDto).ToList());
        }

        var beforeUtc = request.BeforeUtc.Value.ToUniversalTime();
        var results = new List<AuditLogDto>(request.Limit);
        var pageSize = Math.Max(request.Limit * 2, 100);
        var skip = 0;

        for (var page = 0; page < MaxCursorScanPages && results.Count < request.Limit; page++)
        {
            var batch = await query
                .Skip(skip)
                .Take(pageSize)
                .ToListAsync(ct)
                .ConfigureAwait(false);

            if (batch.Count == 0)
            {
                break;
            }

            foreach (var row in batch)
            {
                var dto = ToDto(row);
                if (dto.TimestampUtc < beforeUtc)
                {
                    results.Add(dto);
                    if (results.Count >= request.Limit)
                    {
                        break;
                    }
                }
            }

            if (batch.Count < pageSize)
            {
                break;
            }

            skip += batch.Count;
        }

        return Result<IReadOnlyList<AuditLogDto>>.Success(results);
    }

    private static AuditLogDto ToDto(AuditLogEntity entity)
    {
        var timestamp = DateTimeOffset.TryParse(
            entity.TimestampUtc,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out var parsed)
            ? parsed.ToUniversalTime()
            : DateTimeOffset.UnixEpoch;

        return new AuditLogDto(
            entity.Id,
            timestamp,
            entity.RequestId,
            entity.ActorType,
            entity.ProfileSlug,
            entity.UpstreamSlug,
            entity.ToolName,
            entity.Decision,
            entity.ErrorCode,
            entity.DurationMs,
            entity.Summary,
            entity.TransportType,
            entity.ClientId,
            entity.ActorName);
    }
}
