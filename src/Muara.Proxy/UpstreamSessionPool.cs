using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;
using Muara.Core.Contracts;

namespace Muara.Proxy;

public sealed class UpstreamSessionPool(
    IOptions<MuaraOptions> options,
    ILoggerFactory loggerFactory) : IAsyncDisposable
{
    private readonly ConcurrentDictionary<string, SessionSlot> _slots = new(StringComparer.Ordinal);
    private volatile bool _disposed;

    public async Task<McpClient> GetOrCreateClientAsync(UpstreamTarget upstream, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(upstream);
        ObjectDisposedException.ThrowIf(_disposed, this);

        var slot = _slots.GetOrAdd(upstream.Slug, static _ => new SessionSlot());
        await slot.Gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (slot.Client is not null &&
                string.Equals(slot.Fingerprint, upstream.ConfigFingerprint, StringComparison.Ordinal))
            {
                return slot.Client;
            }

            await DisposeSlotContentsAsync(slot).ConfigureAwait(false);

            var allowPrivate = options.Value.Security.AllowPrivateNetworkUpstreams;
            var urlResult = UpstreamUrlValidator.ValidateUrl(upstream.Url, allowPrivate);
            if (urlResult.IsFailure)
            {
                throw new InvalidOperationException(urlResult.Error!.ErrorCode);
            }

            var handler = CreateSafeSocketsHandler(allowPrivate);
            var httpClient = new HttpClient(handler, disposeHandler: true)
            {
                // Per-call and per-discovery timeouts are enforced with linked CancellationTokenSources.
                Timeout = Timeout.InfiniteTimeSpan
            };

            var transportOptions = new HttpClientTransportOptions
            {
                Endpoint = urlResult.Value!,
                Name = upstream.Slug,
                TransportMode = HttpTransportMode.StreamableHttp,
                AdditionalHeaders = BuildAuthHeaders(upstream)
            };

            var transport = new HttpClientTransport(
                transportOptions,
                httpClient,
                loggerFactory,
                ownsHttpClient: true);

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

                slot.Client = client;
                slot.Transport = transport;
                slot.Fingerprint = upstream.ConfigFingerprint;
                return client;
            }
            catch
            {
                await transport.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            slot.Gate.Release();
        }
    }

    public async Task InvalidateAsync(string upstreamSlug, CancellationToken ct = default)
    {
        if (!_slots.TryGetValue(upstreamSlug, out var slot))
        {
            return;
        }

        await slot.Gate.WaitAsync(ct).ConfigureAwait(false);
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
        _disposed = true;

        foreach (var kvp in _slots)
        {
            var slot = kvp.Value;
            await slot.Gate.WaitAsync().ConfigureAwait(false);
            try
            {
                await DisposeSlotContentsAsync(slot).ConfigureAwait(false);
            }
            finally
            {
                slot.Gate.Release();
                slot.Gate.Dispose();
            }
        }

        _slots.Clear();
    }

    private static async Task DisposeSlotContentsAsync(SessionSlot slot)
    {
        var client = slot.Client;
        var transport = slot.Transport;
        slot.Client = null;
        slot.Transport = null;
        slot.Fingerprint = null;

        if (client is not null)
        {
            try
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                // Best-effort disposal of stale upstream session.
            }
        }

        if (transport is not null)
        {
            try
            {
                await transport.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                // Best-effort disposal of transport and owned HttpClient.
            }
        }
    }

    private static SocketsHttpHandler CreateSafeSocketsHandler(bool allowPrivateNetworkUpstreams)
    {
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectTimeout = TimeSpan.FromSeconds(10),
            ConnectCallback = async (context, ct) =>
            {
                var host = context.DnsEndPoint.Host;
                IPAddress[] addresses;

                if (IPAddress.TryParse(host.Trim('[', ']'), out var literalIp))
                {
                    addresses = [literalIp];
                }
                else
                {
                    addresses = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
                }

                if (addresses.Length == 0)
                {
                    throw new HttpRequestException($"Unable to resolve host '{host}'.");
                }

                foreach (var address in addresses)
                {
                    var check = UpstreamUrlValidator.ValidateIpAddress(address, allowPrivateNetworkUpstreams);
                    if (check.IsFailure)
                    {
                        throw new HttpRequestException(check.Error!.ErrorCode);
                    }
                }

                Exception? lastError = null;
                foreach (var address in addresses)
                {
                    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                    {
                        NoDelay = true
                    };

                    try
                    {
                        await socket.ConnectAsync(address, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        socket.Dispose();
                        lastError = ex;
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                }

                throw lastError ?? new HttpRequestException($"Failed to connect to '{host}'.");
            }
        };
    }

    private static Dictionary<string, string>? BuildAuthHeaders(UpstreamTarget upstream)
    {
        if (string.Equals(upstream.AuthType, MuaraConstants.AuthTypes.None, StringComparison.Ordinal) ||
            string.IsNullOrEmpty(upstream.SecretPlaintext))
        {
            return null;
        }

        if (string.Equals(upstream.AuthType, MuaraConstants.AuthTypes.Bearer, StringComparison.Ordinal))
        {
            var value = upstream.SecretPlaintext.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                ? upstream.SecretPlaintext
                : $"Bearer {upstream.SecretPlaintext}";

            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["Authorization"] = value
            };
        }

        if (string.Equals(upstream.AuthType, MuaraConstants.AuthTypes.CustomHeader, StringComparison.Ordinal) &&
            !string.IsNullOrWhiteSpace(upstream.AuthHeaderName))
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [upstream.AuthHeaderName] = upstream.SecretPlaintext
            };
        }

        return null;
    }

    private sealed class SessionSlot
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public McpClient? Client { get; set; }
        public HttpClientTransport? Transport { get; set; }
        public string? Fingerprint { get; set; }
    }
}
