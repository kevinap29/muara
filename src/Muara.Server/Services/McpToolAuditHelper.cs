using System.Diagnostics;
using System.Text.Json;
using ModelContextProtocol.Protocol;
using Muara.Core.Contracts;
using Muara.Proxy;

namespace Muara.Server.Services;

internal static class McpToolAuditHelper
{
    public static async Task<CallToolResult> InvokeAndAuditAsync(
        IToolCatalogAggregator aggregator,
        IAuditLogWriter auditLogWriter,
        LiveAuditPayloadBuffer? payloadBuffer,
        string requestId,
        string actorType,
        string profileSlug,
        string toolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        CancellationToken ct,
        string? clientId = null,
        string? actorName = null)
    {
        var sw = Stopwatch.StartNew();
        var execution = await aggregator
            .CallToolWithMetadataAsync(profileSlug, toolName, arguments, ct)
            .ConfigureAwait(false);
        sw.Stop();

        var result = execution.Result;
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

        var upstreamSlug = !string.IsNullOrWhiteSpace(execution.UpstreamSlug)
            ? execution.UpstreamSlug
            : gatewayUpstream;
        var transportType = execution.TransportType;

        var decision = result.IsError == true
            ? ServerConstants.Decisions.Error
            : ServerConstants.Decisions.Allow;

        var summary = isGatewayError
            ? $"Tool '{toolName}' failed with gateway error '{gatewayErrorCode ?? "UNKNOWN"}'."
            : result.IsError == true
                ? $"Tool '{toolName}' returned an upstream application error."
                : $"Tool '{toolName}' executed successfully.";

        var recordedAt = DateTimeOffset.UtcNow;
        payloadBuffer?.Record(
            requestId,
            recordedAt,
            upstreamSlug,
            transportType,
            toolName,
            decision,
            gatewayErrorCode,
            sw.ElapsedMilliseconds,
            arguments,
            result);

        await auditLogWriter.WriteAsync(
            new AuditLogEntry(
                requestId,
                actorType,
                profileSlug,
                upstreamSlug,
                toolName,
                decision,
                gatewayErrorCode,
                sw.ElapsedMilliseconds,
                summary,
                transportType,
                clientId,
                actorName),
            ct).ConfigureAwait(false);

        return result;
    }
}
