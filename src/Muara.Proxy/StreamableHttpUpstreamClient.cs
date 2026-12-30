using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;

namespace Muara.Proxy;

public sealed class StreamableHttpUpstreamClient(
    UpstreamSessionPool sessionPool,
    IOptions<MuaraOptions> options,
    IOutputRedactor redactor,
    ILogger<StreamableHttpUpstreamClient> logger) : IUpstreamProxyClient
{
    private const int MaxDiscoveryPages = 50;

    public async Task<UpstreamDiscoveryResult> DiscoverToolsAsync(
        UpstreamTarget upstream,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upstream);

        var urlValidation = UpstreamUrlValidator.ValidateUrl(
            upstream.Url,
            options.Value.Security.AllowPrivateNetworkUpstreams);
        if (urlValidation.IsFailure)
        {
            return new UpstreamDiscoveryResult(
                Reachable: false,
                ServerName: null,
                ServerVersion: null,
                LatencyMs: 0,
                Tools: [],
                ErrorCode: urlValidation.Error!.ErrorCode,
                Message: urlValidation.Error.Message);
        }

        var sw = Stopwatch.StartNew();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(upstream.DiscoveryTimeoutSec, 1, MuaraConstants.MaxDiscoveryTimeoutSec)));

        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                var client = await sessionPool.GetOrCreateClientAsync(upstream, timeoutCts.Token).ConfigureAwait(false);
                var tools = new List<Tool>();
                var seenCursors = new HashSet<string>(StringComparer.Ordinal);
                string? cursor = null;
                var pageCount = 0;

                while (true)
                {
                    if (pageCount >= MaxDiscoveryPages)
                    {
                        sw.Stop();
                        await sessionPool.InvalidateAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
                        return new UpstreamDiscoveryResult(
                            Reachable: false,
                            ServerName: client.ServerInfo?.Name,
                            ServerVersion: client.ServerInfo?.Version,
                            LatencyMs: sw.ElapsedMilliseconds,
                            Tools: [],
                            ErrorCode: MuaraConstants.ErrorCodes.UpstreamProtocolError,
                            Message: $"Upstream '{upstream.Slug}' exceeded maximum tool discovery page limit ({MaxDiscoveryPages}).");
                    }

                    pageCount++;
                    var listResult = await client
                        .ListToolsAsync(new ListToolsRequestParams { Cursor = cursor }, timeoutCts.Token)
                        .ConfigureAwait(false);

                    if (listResult.Tools is not null)
                    {
                        tools.AddRange(listResult.Tools);
                    }

                    var nextCursor = listResult.NextCursor;
                    if (string.IsNullOrEmpty(nextCursor))
                    {
                        break;
                    }

                    if (!seenCursors.Add(nextCursor))
                    {
                        sw.Stop();
                        await sessionPool.InvalidateAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
                        return new UpstreamDiscoveryResult(
                            Reachable: false,
                            ServerName: client.ServerInfo?.Name,
                            ServerVersion: client.ServerInfo?.Version,
                            LatencyMs: sw.ElapsedMilliseconds,
                            Tools: [],
                            ErrorCode: MuaraConstants.ErrorCodes.UpstreamProtocolError,
                            Message: $"Upstream '{upstream.Slug}' returned a duplicate pagination cursor during tool discovery.");
                    }

                    cursor = nextCursor;
                }

                sw.Stop();
                return new UpstreamDiscoveryResult(
                    Reachable: true,
                    ServerName: client.ServerInfo?.Name,
                    ServerVersion: client.ServerInfo?.Version,
                    LatencyMs: sw.ElapsedMilliseconds,
                    Tools: tools,
                    ErrorCode: null,
                    Message: null);
            }
            catch (Exception ex) when (attempt == 0 && IsSessionResetCandidate(ex, ct))
            {
                logger.LogDebug(
                    "Upstream '{Upstream}' session invalidated during discovery; reinitializing once.",
                    upstream.Slug);
                await sessionPool.InvalidateAsync(upstream.Slug, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                sw.Stop();
                await sessionPool.InvalidateAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
                return new UpstreamDiscoveryResult(
                    Reachable: false,
                    ServerName: null,
                    ServerVersion: null,
                    LatencyMs: sw.ElapsedMilliseconds,
                    Tools: [],
                    ErrorCode: MuaraConstants.ErrorCodes.UpstreamTimeout,
                    Message: $"Upstream '{upstream.Slug}' timed out during tool discovery.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                sw.Stop();
                var errorCode = ClassifyError(ex);
                logger.LogWarning(
                    "Upstream '{Upstream}' discovery failed with {ErrorCode}: {Detail}",
                    upstream.Slug,
                    errorCode,
                    redactor.Redact(ex.GetType().Name));
                await sessionPool.InvalidateAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);

                return new UpstreamDiscoveryResult(
                    Reachable: false,
                    ServerName: null,
                    ServerVersion: null,
                    LatencyMs: sw.ElapsedMilliseconds,
                    Tools: [],
                    ErrorCode: errorCode,
                    Message: BuildSafeMessage(upstream.Slug, errorCode));
            }
        }

        sw.Stop();
        return new UpstreamDiscoveryResult(
            Reachable: false,
            ServerName: null,
            ServerVersion: null,
            LatencyMs: sw.ElapsedMilliseconds,
            Tools: [],
            ErrorCode: MuaraConstants.ErrorCodes.UpstreamOffline,
            Message: BuildSafeMessage(upstream.Slug, MuaraConstants.ErrorCodes.UpstreamOffline));
    }

    public async Task<CallToolResult> CallToolAsync(
        UpstreamTarget upstream,
        string upstreamToolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        string profileSlug,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upstream);

        var urlValidation = UpstreamUrlValidator.ValidateUrl(
            upstream.Url,
            options.Value.Security.AllowPrivateNetworkUpstreams);
        if (urlValidation.IsFailure)
        {
            return McpErrorResultBuilder.Create(
                urlValidation.Error!.ErrorCode,
                upstream.Slug,
                profileSlug,
                urlValidation.Error.Message,
                retryable: false);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(upstream.CallTimeoutSec, 1, MuaraConstants.MaxCallTimeoutSec)));

        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                var client = await sessionPool.GetOrCreateClientAsync(upstream, timeoutCts.Token).ConfigureAwait(false);
                var callParams = new CallToolRequestParams
                {
                    Name = upstreamToolName,
                    Arguments = arguments is null ? null : new Dictionary<string, JsonElement>(arguments)
                };

                // Return the upstream CallToolResult directly for 100% lossless TextContentBlock + StructuredContent pass-through.
                return await client.CallToolAsync(callParams, timeoutCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (attempt == 0 && IsSessionResetCandidate(ex, ct))
            {
                logger.LogInformation(
                    "Upstream '{Upstream}' returned session-expired/404 during tool call '{Tool}'; reinitializing session once.",
                    upstream.Slug,
                    upstreamToolName);
                await sessionPool.InvalidateAsync(upstream.Slug, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                return McpErrorResultBuilder.Create(
                    MuaraConstants.ErrorCodes.UpstreamTimeout,
                    upstream.Slug,
                    profileSlug,
                    $"Upstream '{upstream.Slug}' timed out after {upstream.CallTimeoutSec}s while executing '{upstreamToolName}'.",
                    retryable: true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var errorCode = ClassifyError(ex);
                logger.LogWarning(
                    "Upstream '{Upstream}' call to '{Tool}' failed with {ErrorCode} ({ExceptionType}).",
                    upstream.Slug,
                    upstreamToolName,
                    errorCode,
                    redactor.Redact(ex.GetType().Name));

                if (string.Equals(errorCode, MuaraConstants.ErrorCodes.UpstreamOffline, StringComparison.Ordinal))
                {
                    await sessionPool.InvalidateAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
                }

                return McpErrorResultBuilder.Create(
                    errorCode,
                    upstream.Slug,
                    profileSlug,
                    BuildSafeMessage(upstream.Slug, errorCode),
                    retryable: string.Equals(errorCode, MuaraConstants.ErrorCodes.UpstreamOffline, StringComparison.Ordinal));
            }
        }

        return McpErrorResultBuilder.Create(
            MuaraConstants.ErrorCodes.UpstreamOffline,
            upstream.Slug,
            profileSlug,
            BuildSafeMessage(upstream.Slug, MuaraConstants.ErrorCodes.UpstreamOffline),
            retryable: true);
    }

    public Task InvalidateSessionAsync(string upstreamSlug, CancellationToken ct = default) =>
        sessionPool.InvalidateAsync(upstreamSlug, ct);

    public ValueTask DisposeAsync() => sessionPool.DisposeAsync();

    private static bool IsSessionResetCandidate(Exception ex, CancellationToken callerCt)
    {
        if (callerCt.IsCancellationRequested)
        {
            return false;
        }

        for (var cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is ClientTransportClosedException
                {
                    Details: HttpClientCompletionDetails { HttpStatusCode: HttpStatusCode.NotFound }
                })
            {
                return true;
            }

            if (cur is HttpRequestException { StatusCode: HttpStatusCode.NotFound })
            {
                return true;
            }
        }

        return false;
    }

    private static string ClassifyError(Exception ex)
    {
        for (var cur = ex; cur is not null; cur = cur.InnerException)
        {
            if ((cur is HttpRequestException { StatusCode: null } || cur is InvalidOperationException) &&
                string.Equals(cur.Message, MuaraConstants.ErrorCodes.SsrfBlocked, StringComparison.Ordinal))
            {
                return MuaraConstants.ErrorCodes.SsrfBlocked;
            }

            if (cur is ClientTransportClosedException
                {
                    Details: HttpClientCompletionDetails { HttpStatusCode: { } closedStatus }
                })
            {
                return ClassifyHttpStatusCode(closedStatus);
            }

            if (cur is HttpRequestException httpEx)
            {
                return httpEx.StatusCode is { } httpStatus
                    ? ClassifyHttpStatusCode(httpStatus)
                    : MuaraConstants.ErrorCodes.UpstreamOffline;
            }

            if (cur is McpProtocolException or McpException or JsonException)
            {
                return MuaraConstants.ErrorCodes.UpstreamProtocolError;
            }
        }

        return MuaraConstants.ErrorCodes.UpstreamOffline;
    }

    private static string ClassifyHttpStatusCode(HttpStatusCode statusCode)
    {
        if (statusCode is HttpStatusCode.Found or HttpStatusCode.MovedPermanently
            or HttpStatusCode.RedirectKeepVerb or HttpStatusCode.PermanentRedirect
            or HttpStatusCode.SeeOther)
        {
            return MuaraConstants.ErrorCodes.UpstreamProtocolError;
        }

        if (statusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden
            or HttpStatusCode.BadRequest or HttpStatusCode.MethodNotAllowed
            or HttpStatusCode.UnsupportedMediaType)
        {
            return MuaraConstants.ErrorCodes.UpstreamProtocolError;
        }

        return MuaraConstants.ErrorCodes.UpstreamOffline;
    }

    private static string BuildSafeMessage(string upstreamSlug, string errorCode) =>
        errorCode switch
        {
            MuaraConstants.ErrorCodes.SsrfBlocked =>
                $"Upstream '{upstreamSlug}' target address is blocked by SSRF policy.",
            MuaraConstants.ErrorCodes.UpstreamTimeout =>
                $"Upstream '{upstreamSlug}' timed out.",
            MuaraConstants.ErrorCodes.UpstreamProtocolError =>
                $"Upstream '{upstreamSlug}' returned an invalid MCP or HTTP response.",
            _ =>
                $"Upstream '{upstreamSlug}' is currently unreachable."
        };
}
