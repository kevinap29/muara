using System.Diagnostics;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Proxy;

namespace Muara.Server.Services;

internal static class McpToolAuditHelper
{
    public static async Task<CallToolResult> InvokeAndAuditAsync(
        IToolCatalogAggregator aggregator,
        IAuditLogWriter auditLogWriter,
        IDbContextFactory<MuaraDbContext>? dbContextFactory,
        string requestId,
        string actorType,
        string profileSlug,
        string toolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var result = await aggregator.CallToolAsync(profileSlug, toolName, arguments, ct).ConfigureAwait(false);
        sw.Stop();

        string? gatewayUpstream = null;
        string? gatewayErrorCode = null;
        var isGatewayError = McpErrorResultBuilder.IsGatewayError(result);
        if (isGatewayError && result.StructuredContent is { ValueKind: JsonValueKind.Object } structured)
        {
            if (structured.TryGetProperty("upstream", out var upsProp) && upsProp.ValueKind == JsonValueKind.String)
            {
                gatewayUpstream = upsProp.GetString();
            }

            if (structured.TryGetProperty("errorCode", out var errProp) && errProp.ValueKind == JsonValueKind.String)
            {
                gatewayErrorCode = errProp.GetString();
            }
        }

        var transportType = await TryResolveTransportTypeAsync(
            dbContextFactory,
            profileSlug,
            toolName,
            gatewayUpstream,
            ct).ConfigureAwait(false);

        var decision = result.IsError == true
            ? ServerConstants.Decisions.Error
            : ServerConstants.Decisions.Allow;

        var summary = isGatewayError
            ? $"Tool '{toolName}' failed with gateway error '{gatewayErrorCode ?? "UNKNOWN"}'."
            : result.IsError == true
                ? $"Tool '{toolName}' returned an upstream application error."
                : $"Tool '{toolName}' executed successfully.";

        await auditLogWriter.WriteAsync(
            new AuditLogEntry(
                requestId,
                actorType,
                profileSlug,
                gatewayUpstream,
                toolName,
                decision,
                gatewayErrorCode,
                sw.ElapsedMilliseconds,
                summary,
                transportType),
            ct).ConfigureAwait(false);

        return result;
    }

    private static async Task<string?> TryResolveTransportTypeAsync(
        IDbContextFactory<MuaraDbContext>? dbContextFactory,
        string profileSlug,
        string toolName,
        string? upstreamSlug,
        CancellationToken ct)
    {
        if (dbContextFactory is null)
        {
            return null;
        }

        try
        {
            await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(upstreamSlug))
            {
                return await db.Upstreams
                    .AsNoTracking()
                    .Where(u => u.Slug == upstreamSlug)
                    .Select(u => u.TransportType)
                    .FirstOrDefaultAsync(ct)
                    .ConfigureAwait(false);
            }

            var attached = await db.ProfileUpstreams
                .AsNoTracking()
                .Where(pu => pu.Enabled && pu.Profile.Slug == profileSlug)
                .Select(pu => new { pu.Upstream.Slug, pu.Upstream.TransportType })
                .ToListAsync(ct)
                .ConfigureAwait(false);

            if (attached.Count == 1)
            {
                return attached[0].TransportType;
            }

            var prefixMatch = attached
                .OrderByDescending(u => u.Slug.Length)
                .FirstOrDefault(u => toolName.StartsWith(u.Slug + "__", StringComparison.Ordinal));

            return prefixMatch?.TransportType;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }
}
