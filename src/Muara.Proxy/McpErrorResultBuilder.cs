using System.Runtime.CompilerServices;
using System.Text.Json;
using ModelContextProtocol.Protocol;

namespace Muara.Proxy;

public static class McpErrorResultBuilder
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly ConditionalWeakTable<CallToolResult, object> GatewayErrors = new();
    private static readonly object Marker = new();

    public static CallToolResult Create(
        string errorCode,
        string? upstream,
        string? profile,
        string message,
        bool retryable)
    {
        var payload = new GatewayToolErrorPayload(
            errorCode,
            upstream,
            profile,
            message,
            retryable);

        var json = JsonSerializer.Serialize(payload, JsonOptions);
        var element = JsonSerializer.SerializeToElement(payload, JsonOptions);

        var result = new CallToolResult
        {
            IsError = true,
            Content = [new TextContentBlock { Text = json }],
            StructuredContent = element
        };

        GatewayErrors.AddOrUpdate(result, Marker);
        return result;
    }

    internal static bool IsGatewayError(CallToolResult result) =>
        GatewayErrors.TryGetValue(result, out _);

    private sealed record GatewayToolErrorPayload(
        string ErrorCode,
        string? Upstream,
        string? Profile,
        string Message,
        bool Retryable);
}
