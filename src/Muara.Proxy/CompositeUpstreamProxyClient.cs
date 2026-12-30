using System.Text.Json;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;

namespace Muara.Proxy;

public sealed class CompositeUpstreamProxyClient(
    StreamableHttpUpstreamClient httpClient,
    StdioUpstreamClient stdioClient) : IUpstreamProxyClient
{
    public IReadOnlyList<string> GetRedactedStderr(string upstreamSlug) =>
        stdioClient.GetRedactedStderr(upstreamSlug);

    public Task<UpstreamDiscoveryResult> DiscoverToolsAsync(
        UpstreamTarget upstream,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upstream);
        return IsStdio(upstream)
            ? stdioClient.DiscoverToolsAsync(upstream, ct)
            : httpClient.DiscoverToolsAsync(upstream, ct);
    }

    public Task<CallToolResult> CallToolAsync(
        UpstreamTarget upstream,
        string upstreamToolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        string profileSlug,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upstream);
        return IsStdio(upstream)
            ? stdioClient.CallToolAsync(upstream, upstreamToolName, arguments, profileSlug, ct)
            : httpClient.CallToolAsync(upstream, upstreamToolName, arguments, profileSlug, ct);
    }

    public async Task InvalidateSessionAsync(string upstreamSlug, CancellationToken ct = default)
    {
        try
        {
            await httpClient.InvalidateSessionAsync(upstreamSlug, ct).ConfigureAwait(false);
        }
        finally
        {
            await stdioClient.InvalidateSessionAsync(upstreamSlug, ct).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            await httpClient.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            await stdioClient.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static bool IsStdio(UpstreamTarget upstream) =>
        string.Equals(upstream.TransportType, MuaraConstants.TransportTypes.Stdio, StringComparison.Ordinal);
}
