using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;

namespace Muara.Proxy;

public sealed class StdioUpstreamClient(
    IOptions<MuaraOptions> options,
    IOutputRedactor redactor,
    ILoggerFactory loggerFactory,
    IGatewaySettingsProvider? settingsProvider = null) : IUpstreamProxyClient
{
    private const int MaxDiscoveryPages = 50;

    private static readonly StringComparer EnvKeyComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private readonly ConcurrentDictionary<string, SessionSlot> _slots = new(StringComparer.Ordinal);
    private readonly ILogger<StdioUpstreamClient> _logger = loggerFactory.CreateLogger<StdioUpstreamClient>();
    private int _disposed;

    public IReadOnlyList<string> GetRedactedStderr(string upstreamSlug) =>
        _slots.TryGetValue(upstreamSlug, out var slot) ? slot.StderrBuffer.GetLines() : [];

    public async Task<UpstreamDiscoveryResult> DiscoverToolsAsync(
        UpstreamTarget upstream,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upstream);

        var sw = Stopwatch.StartNew();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(upstream.DiscoveryTimeoutSec, 1, MuaraConstants.MaxDiscoveryTimeoutSec)));

        try
        {
            var client = await GetOrCreateClientAsync(upstream, timeoutCts.Token).ConfigureAwait(false);
            var tools = new List<Tool>();
            var seenCursors = new HashSet<string>(StringComparer.Ordinal);
            string? cursor = null;
            var pageCount = 0;

            while (true)
            {
                if (pageCount >= MaxDiscoveryPages)
                {
                    sw.Stop();
                    await InvalidateSessionAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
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
                    await InvalidateSessionAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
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
        catch (StdioPolicyException ex)
        {
            sw.Stop();
            return new UpstreamDiscoveryResult(
                Reachable: false,
                ServerName: null,
                ServerVersion: null,
                LatencyMs: sw.ElapsedMilliseconds,
                Tools: [],
                ErrorCode: ex.ErrorCode,
                Message: ex.SafeMessage);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            sw.Stop();
            await InvalidateSessionAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
            return new UpstreamDiscoveryResult(
                Reachable: false,
                ServerName: null,
                ServerVersion: null,
                LatencyMs: sw.ElapsedMilliseconds,
                Tools: [],
                ErrorCode: MuaraConstants.ErrorCodes.UpstreamTimeout,
                Message: BuildSafeMessage(upstream.Slug, MuaraConstants.ErrorCodes.UpstreamTimeout));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            var errorCode = ClassifyError(ex);
            _logger.LogWarning(
                "Stdio upstream '{Upstream}' discovery failed with {ErrorCode} ({ExceptionType}).",
                upstream.Slug,
                errorCode,
                redactor.Redact(ex.GetType().Name));
            await InvalidateSessionAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);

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

    public async Task<CallToolResult> CallToolAsync(
        UpstreamTarget upstream,
        string upstreamToolName,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        string profileSlug,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upstream);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(upstream.CallTimeoutSec, 1, MuaraConstants.MaxCallTimeoutSec)));

        try
        {
            var client = await GetOrCreateClientAsync(upstream, timeoutCts.Token).ConfigureAwait(false);
            var callParams = new CallToolRequestParams
            {
                Name = upstreamToolName,
                Arguments = arguments is null ? null : new Dictionary<string, JsonElement>(arguments)
            };

            return await client.CallToolAsync(callParams, timeoutCts.Token).ConfigureAwait(false);
        }
        catch (StdioPolicyException ex)
        {
            return McpErrorResultBuilder.Create(
                ex.ErrorCode,
                upstream.Slug,
                profileSlug,
                ex.SafeMessage,
                retryable: false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            await InvalidateSessionAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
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
            _logger.LogWarning(
                "Stdio upstream '{Upstream}' call to '{Tool}' failed with {ErrorCode} ({ExceptionType}).",
                upstream.Slug,
                upstreamToolName,
                errorCode,
                redactor.Redact(ex.GetType().Name));

            if (string.Equals(errorCode, MuaraConstants.ErrorCodes.UpstreamOffline, StringComparison.Ordinal) ||
                string.Equals(errorCode, MuaraConstants.ErrorCodes.UpstreamTimeout, StringComparison.Ordinal) ||
                ContainsJsonException(ex))
            {
                await InvalidateSessionAsync(upstream.Slug, CancellationToken.None).ConfigureAwait(false);
            }

            return McpErrorResultBuilder.Create(
                errorCode,
                upstream.Slug,
                profileSlug,
                BuildSafeMessage(upstream.Slug, errorCode),
                retryable: string.Equals(errorCode, MuaraConstants.ErrorCodes.UpstreamOffline, StringComparison.Ordinal));
        }
    }

    public async Task InvalidateSessionAsync(string upstreamSlug, CancellationToken ct = default)
    {
        if (!_slots.TryGetValue(upstreamSlug, out var slot))
        {
            return;
        }

        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            await slot.Gate.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            await DisposeSlotContentsAsync(slot).ConfigureAwait(false);
        }
        finally
        {
            slot.Gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        var shutdownSec = Math.Clamp(
            settingsProvider?.Current.StdioShutdownTimeoutSeconds ?? options.Value.Proxy.StdioShutdownTimeoutSeconds,
            1,
            10);
        var gateTimeout = TimeSpan.FromSeconds(shutdownSec);

        foreach (var kvp in _slots)
        {
            var slot = kvp.Value;
            var acquired = false;
            try
            {
                acquired = await slot.Gate.WaitAsync(gateTimeout).ConfigureAwait(false);
                if (!acquired)
                {
                    _logger.LogWarning(
                        "Timed out waiting for stdio upstream '{Upstream}' gate during shutdown.",
                        kvp.Key);
                }

                await DisposeSlotContentsAsync(slot).ConfigureAwait(false);
            }
            finally
            {
                if (acquired)
                {
                    slot.Gate.Release();
                    slot.Gate.Dispose();
                }
            }
        }

        _slots.Clear();
    }

    private async Task<McpClient> GetOrCreateClientAsync(UpstreamTarget upstream, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var slot = _slots.GetOrAdd(upstream.Slug, _ => new SessionSlot(new StdioStderrRingBuffer(redactor)));
        await slot.Gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            var validated = StdioUpstreamPolicy.Validate(
                options.Value.Security,
                upstream.StdioCommand,
                upstream.StdioArgs,
                upstream.StdioWorkingDir,
                upstream.StdioEnv,
                upstream.StdioSecretEnv,
                requireWorkingDirExists: true);

            if (validated.IsFailure)
            {
                await DisposeSlotContentsAsync(slot).ConfigureAwait(false);
                throw new StdioPolicyException(validated.Error!.ErrorCode, validated.Error.Message);
            }

            if (slot.Client is not null &&
                string.Equals(slot.Fingerprint, upstream.ConfigFingerprint, StringComparison.Ordinal))
            {
                return slot.Client;
            }

            await DisposeSlotContentsAsync(slot).ConfigureAwait(false);
            slot.StderrBuffer.Clear();

            var env = BuildChildEnvironment(validated.Value!.Env, validated.Value.SecretEnv);
            var shutdownSec = Math.Clamp(
                settingsProvider?.Current.StdioShutdownTimeoutSeconds ?? options.Value.Proxy.StdioShutdownTimeoutSeconds,
                1,
                10);

            var transportOptions = new StdioClientTransportOptions
            {
                Name = upstream.Slug,
                Command = validated.Value.Command,
                Arguments = validated.Value.Args.Count > 0 ? validated.Value.Args.ToArray() : null,
                WorkingDirectory = validated.Value.WorkingDir,
                InheritEnvironmentVariables = false,
                EnvironmentVariables = env,
                ShutdownTimeout = TimeSpan.FromSeconds(shutdownSec),
                StandardErrorLines = line => slot.StderrBuffer.AddLine(line)
            };

            var transport = new OwnedClientTransport(new StdioClientTransport(transportOptions, loggerFactory));
            var ownershipTransferred = false;
            try
            {
                var clientOptions = new McpClientOptions
                {
                    ClientInfo = new Implementation
                    {
                        Name = options.Value.Proxy.ClientName,
                        Version = MuaraVersion.Current
                    }
                };

                var client = await McpClient
                    .CreateAsync(transport, clientOptions, loggerFactory, ct)
                    .ConfigureAwait(false);

                ownershipTransferred = true;

                if (Volatile.Read(ref _disposed) != 0)
                {
                    try
                    {
                        await client.DisposeAsync().ConfigureAwait(false);
                    }
                    catch
                    {
                        // Best-effort cleanup when disposed mid-handshake.
                    }

                    throw new ObjectDisposedException(nameof(StdioUpstreamClient));
                }

                slot.Client = client;
                slot.Fingerprint = upstream.ConfigFingerprint;

                // Re-check after publishing to close the race where DisposeAsync timed out on the gate
                // and drained the slot between the pre-publish check and assignment.
                if (Volatile.Read(ref _disposed) != 0)
                {
                    var leaked = slot.TakeClient();
                    if (leaked is not null)
                    {
                        try
                        {
                            await leaked.DisposeAsync().ConfigureAwait(false);
                        }
                        catch
                        {
                            // Best-effort cleanup; if TakeClient returned null, DisposeAsync already owns disposal.
                        }
                    }

                    throw new ObjectDisposedException(nameof(StdioUpstreamClient));
                }

                return client;
            }
            catch
            {
                if (!ownershipTransferred)
                {
                    try
                    {
                        await transport.DisposeConnectedAsync().ConfigureAwait(false);
                    }
                    catch
                    {
                        // Preserve original startup/cancellation failure after best-effort transport cleanup.
                    }
                }

                throw;
            }
        }
        finally
        {
            slot.Gate.Release();
        }
    }

    private static Dictionary<string, string?> BuildChildEnvironment(
        IReadOnlyDictionary<string, string> nonSecretEnv,
        IReadOnlyDictionary<string, string> secretEnv)
    {
        var defaults = StdioClientTransportOptions.GetDefaultEnvironmentVariables();
        var env = new Dictionary<string, string?>(EnvKeyComparer);

        foreach (var (key, value) in defaults)
        {
            // Keep SDK default PATH/PATHEXT/COMSPEC so allowlisted bare executables can still launch;
            // only strip reserved Muara configuration prefixes if ever present.
            if (!StdioUpstreamPolicy.IsReservedMuaraEnvironmentVariable(key))
            {
                env[key] = value;
            }
        }

        var plainKeys = new HashSet<string>(EnvKeyComparer);
        foreach (var (key, value) in nonSecretEnv)
        {
            if (StdioUpstreamPolicy.IsBlockedEnvironmentVariableName(key))
            {
                throw new StdioPolicyException(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "Stdio upstream environment cannot override reserved or dangerous environment variables.");
            }

            plainKeys.Add(key);
            env[key] = value;
        }

        foreach (var (key, value) in secretEnv)
        {
            if (StdioUpstreamPolicy.IsBlockedEnvironmentVariableName(key))
            {
                throw new StdioPolicyException(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "Stdio upstream environment cannot override reserved or dangerous environment variables.");
            }

            if (plainKeys.Contains(key))
            {
                throw new StdioPolicyException(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "StdioEnv and StdioSecretEnv must not define overlapping environment variable names.");
            }

            env[key] = value;
        }

        return env;
    }

    private static async Task DisposeSlotContentsAsync(SessionSlot slot)
    {
        var client = slot.TakeClient();

        if (client is not null)
        {
            try
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                // Best-effort disposal of stdio MCP client and owned child process.
            }
        }
    }

    private static bool ContainsJsonException(Exception ex)
    {
        for (var cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is JsonException)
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
            if (cur is TimeoutException)
            {
                return MuaraConstants.ErrorCodes.UpstreamTimeout;
            }

            if (cur is McpProtocolException or McpException or JsonException)
            {
                return MuaraConstants.ErrorCodes.UpstreamProtocolError;
            }
        }

        return MuaraConstants.ErrorCodes.UpstreamOffline;
    }

    private static string BuildSafeMessage(string upstreamSlug, string errorCode) =>
        errorCode switch
        {
            MuaraConstants.ErrorCodes.UpstreamTimeout =>
                $"Upstream '{upstreamSlug}' timed out.",
            MuaraConstants.ErrorCodes.UpstreamProtocolError =>
                $"Upstream '{upstreamSlug}' returned an invalid MCP response.",
            _ =>
                $"Upstream '{upstreamSlug}' is currently unreachable."
        };

    private sealed class SessionSlot(StdioStderrRingBuffer stderrBuffer)
    {
        private McpClient? _client;

        public SemaphoreSlim Gate { get; } = new(1, 1);
        public McpClient? Client
        {
            get => Volatile.Read(ref _client);
            set => Volatile.Write(ref _client, value);
        }
        public string? Fingerprint { get; set; }
        public StdioStderrRingBuffer StderrBuffer { get; } = stderrBuffer;

        public McpClient? TakeClient()
        {
            Fingerprint = null;
            return Interlocked.Exchange(ref _client, null);
        }
    }

    private sealed class OwnedClientTransport(IClientTransport inner) : IClientTransport
    {
        private ITransport? _connected;

        public string Name => inner.Name;

        public async Task<ITransport> ConnectAsync(CancellationToken cancellationToken = default)
        {
            var connected = await inner.ConnectAsync(cancellationToken).ConfigureAwait(false);
            Volatile.Write(ref _connected, connected);
            return connected;
        }

        public async ValueTask DisposeConnectedAsync()
        {
            var connected = Interlocked.Exchange(ref _connected, null);
            if (connected is not null)
            {
                await connected.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private sealed class StdioPolicyException(string errorCode, string safeMessage) : Exception(errorCode)
    {
        public string ErrorCode { get; } = errorCode;
        public string SafeMessage { get; } = safeMessage;
    }
}
