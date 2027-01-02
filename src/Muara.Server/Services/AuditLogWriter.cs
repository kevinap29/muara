using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Server.Features.Audit;

namespace Muara.Server.Services;

public sealed record AuditLogEntry(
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

public interface IAuditLogWriter
{
    Task WriteAsync(AuditLogEntry entry, CancellationToken ct = default);
}

/// <summary>
/// Persists redacted audit entries into SQLite and emits non-blocking <c>audit_entry</c> SSE events.
/// Never logs raw exception messages.
/// </summary>
public sealed class AuditLogWriter(
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    IOutputRedactor outputRedactor,
    AdminEventBroadcaster eventBroadcaster,
    ILogger<AuditLogWriter> logger) : IAuditLogWriter
{
    public async Task WriteAsync(AuditLogEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        var now = DateTimeOffset.UtcNow;
        var safeSummary = outputRedactor.Redact(Truncate(entry.Summary ?? string.Empty, ServerConstants.AuditSummaryMaxLength));
        var safeErrorCode = string.IsNullOrWhiteSpace(entry.ErrorCode)
            ? null
            : Truncate(entry.ErrorCode.Trim(), 64);

        var entity = new AuditLogEntity
        {
            Id = "aud_" + Guid.NewGuid().ToString("N")[..16],
            TimestampUtc = now.ToString("O", CultureInfo.InvariantCulture),
            RequestId = Truncate(string.IsNullOrWhiteSpace(entry.RequestId) ? Guid.NewGuid().ToString("N") : entry.RequestId.Trim(), 64),
            ActorType = Truncate(string.IsNullOrWhiteSpace(entry.ActorType) ? ServerConstants.ActorTypes.Anonymous : entry.ActorType.Trim(), 32),
            ClientId = SanitizeOptionalActorField(entry.ClientId, outputRedactor, 128),
            ActorName = SanitizeOptionalActorField(entry.ActorName, outputRedactor, 128),
            ProfileSlug = TruncateNullable(entry.ProfileSlug, 64),
            UpstreamSlug = TruncateNullable(entry.UpstreamSlug, 64),
            TransportType = NormalizeTransportType(entry.TransportType),
            ToolName = TruncateNullable(entry.ToolName, 200),
            Decision = Truncate(string.IsNullOrWhiteSpace(entry.Decision) ? ServerConstants.Decisions.Error : entry.Decision.Trim(), 16),
            ErrorCode = safeErrorCode,
            DurationMs = Math.Max(0, entry.DurationMs),
            Summary = safeSummary
        };

        try
        {
            await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            db.AuditLogs.Add(entity);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning("Audit log write skipped ({ExceptionType}).", ex.GetType().Name);
            return;
        }

        var dto = new AuditLogDto(
            entity.Id,
            now,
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

        eventBroadcaster.Publish("audit_entry", dto);
    }

    private static string? NormalizeTransportType(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        return MuaraConstants.TransportTypes.All.Contains(trimmed) ? trimmed : null;
    }

    private static string? SanitizeOptionalActorField(string? value, IOutputRedactor redactor, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var redacted = redactor.Redact(value.Trim());
        return TruncateNullable(redacted, maxLength);
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];

    private static string? TruncateNullable(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        return trimmed.Length <= maxLength ? trimmed : trimmed[..maxLength];
    }
}
