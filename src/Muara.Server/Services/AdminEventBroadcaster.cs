using System.Threading.Channels;

namespace Muara.Server.Services;

public sealed record AdminEventPayload(
    string EventType,
    DateTimeOffset TimestampUtc,
    object? Data);

public sealed class AdminEventSubscription : IAsyncDisposable
{
    private readonly Action _onDispose;
    private int _disposed;

    internal AdminEventSubscription(
        string id,
        string sessionHash,
        Channel<AdminEventPayload> channel,
        Action onDispose)
    {
        Id = id;
        SessionHash = sessionHash;
        Channel = channel;
        _onDispose = onDispose;
    }

    public string Id { get; }
    public string SessionHash { get; }
    public ChannelReader<AdminEventPayload> Reader => Channel.Reader;
    internal Channel<AdminEventPayload> Channel { get; }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Channel.Writer.TryComplete();
            _onDispose();
        }

        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Bounded, non-blocking SSE pub/sub broadcaster for the Admin API.
/// Caps total subscribers (32) and per-session subscribers (8) with <see cref="BoundedChannelFullMode.DropOldest"/>.
/// </summary>
public sealed class AdminEventBroadcaster : IDisposable
{
    private const int ChannelCapacity = 64;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, AdminEventSubscription> _subscribers = new(StringComparer.Ordinal);
    private readonly int _maxTotalClients;
    private readonly int _maxClientsPerSession;
    private bool _disposed;

    public AdminEventBroadcaster(
        int maxTotalClients = ServerConstants.MaxSseTotalClients,
        int maxClientsPerSession = ServerConstants.MaxSseClientsPerSession)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTotalClients, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxClientsPerSession, 1);

        _maxTotalClients = maxTotalClients;
        _maxClientsPerSession = maxClientsPerSession;
    }

    public int ActiveSubscriberCount
    {
        get
        {
            lock (_gate)
            {
                return _subscribers.Count;
            }
        }
    }

    public bool TrySubscribe(string sessionHash, out AdminEventSubscription? subscription)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionHash);

        lock (_gate)
        {
            if (_disposed)
            {
                subscription = null;
                return false;
            }

            if (_subscribers.Count >= _maxTotalClients)
            {
                subscription = null;
                return false;
            }

            var sessionCount = 0;
            foreach (var existing in _subscribers.Values)
            {
                if (string.Equals(existing.SessionHash, sessionHash, StringComparison.Ordinal))
                {
                    sessionCount++;
                }
            }

            if (sessionCount >= _maxClientsPerSession)
            {
                subscription = null;
                return false;
            }

            var id = Guid.NewGuid().ToString("N");
            var channel = Channel.CreateBounded<AdminEventPayload>(new BoundedChannelOptions(ChannelCapacity)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false
            });

            subscription = new AdminEventSubscription(id, sessionHash, channel, () => Unsubscribe(id));
            _subscribers[id] = subscription;
            return true;
        }
    }

    public void Publish(string eventType, object? data = null)
    {
        if (string.IsNullOrWhiteSpace(eventType))
        {
            return;
        }

        List<Channel<AdminEventPayload>> targets;
        lock (_gate)
        {
            if (_disposed || _subscribers.Count == 0)
            {
                return;
            }

            targets = new List<Channel<AdminEventPayload>>(_subscribers.Count);
            foreach (var sub in _subscribers.Values)
            {
                targets.Add(sub.Channel);
            }
        }

        var payload = new AdminEventPayload(eventType, DateTimeOffset.UtcNow, data);
        foreach (var channel in targets)
        {
            try
            {
                channel.Writer.TryWrite(payload);
            }
            catch
            {
                // Never allow a closing/slow subscriber to block or fail publishers.
            }
        }
    }

    public void DisconnectSession(string sessionHash)
    {
        if (string.IsNullOrWhiteSpace(sessionHash))
        {
            return;
        }

        List<AdminEventSubscription> toClose = [];
        lock (_gate)
        {
            foreach (var sub in _subscribers.Values)
            {
                if (string.Equals(sub.SessionHash, sessionHash, StringComparison.Ordinal))
                {
                    toClose.Add(sub);
                }
            }

            foreach (var sub in toClose)
            {
                _subscribers.Remove(sub.Id);
            }
        }

        foreach (var sub in toClose)
        {
            sub.Channel.Writer.TryComplete();
        }
    }

    private void Unsubscribe(string subscriptionId)
    {
        lock (_gate)
        {
            _subscribers.Remove(subscriptionId);
        }
    }

    public void Dispose()
    {
        List<AdminEventSubscription> toClose;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            toClose = [.. _subscribers.Values];
            _subscribers.Clear();
        }

        foreach (var sub in toClose)
        {
            sub.Channel.Writer.TryComplete();
        }
    }
}
