using System.Buffers;
using System.Net.ServerSentEvents;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Muara.Server.Services;

/// <summary>
/// Strictly bounded, in-memory <see cref="ISseEventStreamStore"/> supporting MCP Streamable HTTP
/// <c>Last-Event-ID</c> resumability on low-memory VPS hosts (2 GB RAM / 256 MB cgroup).
/// Enforces hard caps on total streams, events per stream, per-event serialized byte size, and TTL.
/// </summary>
public sealed class BoundedSseEventStreamStore : ISseEventStreamStore
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, StreamEntry> _streamsByKey = new(StringComparer.Ordinal);
    private readonly Dictionary<string, EventIndexEntry> _eventIndex = new(StringComparer.Ordinal);
    private readonly int _maxStreams;
    private readonly int _maxEventsPerStream;
    private readonly int _maxBytesPerEvent;
    private readonly TimeSpan _eventTtl;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<BoundedSseEventStreamStore> _logger;
    private readonly IHttpContextAccessor? _httpContextAccessor;
    private long _droppedOversizedEventCount;

    [ActivatorUtilitiesConstructor]
    public BoundedSseEventStreamStore(
        ILogger<BoundedSseEventStreamStore>? logger = null,
        IHttpContextAccessor? httpContextAccessor = null)
        : this(
            logger: logger,
            timeProvider: null,
            maxStreams: ServerConstants.SseStoreMaxStreams,
            maxEventsPerStream: ServerConstants.SseStoreMaxEventsPerStream,
            maxBytesPerEvent: ServerConstants.SseStoreMaxBytesPerEvent,
            eventTtl: null,
            httpContextAccessor: httpContextAccessor)
    {
    }

    public BoundedSseEventStreamStore(
        ILogger<BoundedSseEventStreamStore>? logger = null,
        TimeProvider? timeProvider = null,
        int maxStreams = ServerConstants.SseStoreMaxStreams,
        int maxEventsPerStream = ServerConstants.SseStoreMaxEventsPerStream,
        int maxBytesPerEvent = ServerConstants.SseStoreMaxBytesPerEvent,
        TimeSpan? eventTtl = null,
        IHttpContextAccessor? httpContextAccessor = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxStreams, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEventsPerStream, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytesPerEvent, 1);

        var ttl = eventTtl ?? TimeSpan.FromMinutes(ServerConstants.SseStoreEventTtlMinutes);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ttl, TimeSpan.Zero);

        _maxStreams = maxStreams;
        _maxEventsPerStream = maxEventsPerStream;
        _maxBytesPerEvent = maxBytesPerEvent;
        _eventTtl = ttl;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<BoundedSseEventStreamStore>.Instance;
        _httpContextAccessor = httpContextAccessor;
    }

    public int ActiveStreamCount
    {
        get
        {
            lock (_gate)
            {
                return _streamsByKey.Count;
            }
        }
    }

    public int IndexedEventCount
    {
        get
        {
            lock (_gate)
            {
                return _eventIndex.Count;
            }
        }
    }

    public long DroppedOversizedEventCount => Interlocked.Read(ref _droppedOversizedEventCount);

    public ValueTask<ISseEventStreamWriter> CreateStreamAsync(
        SseEventStreamOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.SessionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.StreamId);
        cancellationToken.ThrowIfCancellationRequested();

        var now = _timeProvider.GetUtcNow();
        var streamKey = BuildStreamKey(options.SessionId, options.StreamId);

        StreamEntry entry;
        lock (_gate)
        {
            EvictExpiredLocked(now);

            if (_streamsByKey.TryGetValue(streamKey, out var existing))
            {
                RemoveStreamLocked(existing);
            }

            while (_streamsByKey.Count >= _maxStreams)
            {
                EvictOldestStreamLocked();
            }

            var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            entry = new StreamEntry(
                streamKey,
                options.SessionId,
                options.StreamId,
                token,
                options.Mode,
                now);
            _streamsByKey[streamKey] = entry;
        }

        return ValueTask.FromResult<ISseEventStreamWriter>(new BoundedWriter(this, entry));
    }

    public ValueTask<ISseEventStreamReader?> GetStreamReaderAsync(
        string lastEventId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(lastEventId))
        {
            return ValueTask.FromResult<ISseEventStreamReader?>(null);
        }

        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            EvictExpiredLocked(now);

            if (!_eventIndex.TryGetValue(lastEventId.Trim(), out var indexEntry))
            {
                return ValueTask.FromResult<ISseEventStreamReader?>(null);
            }

            var stream = indexEntry.Stream;
            if (stream.Evicted || now - stream.LastActivityUtc >= _eventTtl)
            {
                RemoveStreamLocked(stream);
                return ValueTask.FromResult<ISseEventStreamReader?>(null);
            }

            stream.LastActivityUtc = now;
            return ValueTask.FromResult<ISseEventStreamReader?>(
                new BoundedReader(this, stream, indexEntry.Sequence));
        }
    }

    /// <summary>
    /// Removes all streams associated with a terminated MCP session to reclaim RAM promptly.
    /// </summary>
    public int RemoveSession(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return 0;
        }

        lock (_gate)
        {
            List<StreamEntry>? matching = null;
            foreach (var entry in _streamsByKey.Values)
            {
                if (string.Equals(entry.SessionId, sessionId, StringComparison.Ordinal))
                {
                    matching ??= [];
                    matching.Add(entry);
                }
            }

            if (matching is null)
            {
                return 0;
            }

            foreach (var entry in matching)
            {
                RemoveStreamLocked(entry);
            }

            return matching.Count;
        }
    }

    /// <summary>
    /// Explicitly evicts expired streams and events.
    /// </summary>
    public int SweepExpired()
    {
        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            return EvictExpiredLocked(now);
        }
    }

    private SseItem<JsonRpcMessage?> WriteEventInternal(StreamEntry stream, SseItem<JsonRpcMessage?> sseItem)
    {
        var now = _timeProvider.GetUtcNow();
        var oversized = sseItem.Data is not null && MeasureSerializedUtf8Bytes(sseItem.Data) > _maxBytesPerEvent;
        if (oversized)
        {
            Interlocked.Increment(ref _droppedOversizedEventCount);
            _logger.LogDebug(
                "Skipped buffering oversized SSE event exceeding {MaxBytes} bytes.",
                _maxBytesPerEvent);
        }

        SseItem<JsonRpcMessage?> stamped;
        TaskCompletionSource? signalToNotify = null;

        lock (_gate)
        {
            EvictExpiredLocked(now);

            var sequence = ++stream.NextSequence;
            var eventId = $"evt_{stream.StreamToken}:{sequence}";
            stamped = new SseItem<JsonRpcMessage?>(sseItem.Data, sseItem.EventType)
            {
                EventId = eventId,
                ReconnectionInterval = sseItem.ReconnectionInterval
            };

            if (stream.Evicted)
            {
                return stamped;
            }

            stream.LastActivityUtc = now;

            // Always index the event ID (small metadata) so Last-Event-ID lookup succeeds even if payload was omitted.
            _eventIndex[eventId] = new EventIndexEntry(stream, sequence);
            stream.IndexedEventIds.Enqueue(eventId);

            if (!oversized)
            {
                stream.Events.AddLast(new StoredEvent(sequence, stamped, now));
            }

            // Enforce per-stream FIFO cap across both buffered payloads and indexed event IDs.
            while (stream.Events.Count > _maxEventsPerStream)
            {
                stream.Events.RemoveFirst();
            }

            while (stream.IndexedEventIds.Count > _maxEventsPerStream)
            {
                var droppedId = stream.IndexedEventIds.Dequeue();
                _eventIndex.Remove(droppedId);
            }

            signalToNotify = SwapSignalLocked(stream);
        }

        signalToNotify?.TrySetResult();
        return stamped;
    }

    private void SetModeInternal(StreamEntry stream, SseEventStreamMode mode)
    {
        TaskCompletionSource? signalToNotify;
        lock (_gate)
        {
            stream.Mode = mode;
            stream.LastActivityUtc = _timeProvider.GetUtcNow();
            signalToNotify = SwapSignalLocked(stream);
        }

        signalToNotify?.TrySetResult();
    }

    private void CompleteWriterInternal(StreamEntry stream)
    {
        TaskCompletionSource? signalToNotify;
        lock (_gate)
        {
            stream.WriterDisposed = true;
            signalToNotify = SwapSignalLocked(stream);
        }

        signalToNotify?.TrySetResult();
    }

    private async IAsyncEnumerable<SseItem<JsonRpcMessage?>> ReadEventsInternalAsync(
        StreamEntry stream,
        long afterSequence,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        // When resuming GET /mcp with Last-Event-ID and zero missed events, SseFormatter.WriteAsync awaits
        // MoveNextAsync before writing any body bytes. Flush the 200 text/event-stream headers + `: ok`
        // keepalive immediately so reverse proxies (Cloudflare Tunnel) and clients never stall.
        var httpContext = _httpContextAccessor?.HttpContext;
        if (httpContext is not null &&
            !httpContext.Response.HasStarted &&
            httpContext.Response.StatusCode == StatusCodes.Status200OK &&
            httpContext.Response.ContentType?.StartsWith("text/event-stream", StringComparison.OrdinalIgnoreCase) == true)
        {
            await httpContext.Response.StartAsync(cancellationToken).ConfigureAwait(false);
        }

        var cursor = afterSequence;

        while (!cancellationToken.IsCancellationRequested)
        {
            List<SseItem<JsonRpcMessage?>>? batch = null;
            Task? waitTask = null;
            var shouldEnd = false;

            lock (_gate)
            {
                var now = _timeProvider.GetUtcNow();
                EvictExpiredEventsFromStreamLocked(stream, now);

                if (stream.Evicted || now - stream.LastActivityUtc >= _eventTtl)
                {
                    if (!stream.Evicted)
                    {
                        RemoveStreamLocked(stream);
                    }

                    shouldEnd = true;
                }
                else
                {
                    for (var node = stream.Events.First; node is not null; node = node.Next)
                    {
                        if (node.Value.Sequence > cursor)
                        {
                            batch ??= [];
                            batch.Add(node.Value.Item);
                            cursor = node.Value.Sequence;
                        }
                    }

                    if (batch is null)
                    {
                        if (stream.Mode == SseEventStreamMode.Polling || stream.WriterDisposed)
                        {
                            shouldEnd = true;
                        }
                        else
                        {
                            waitTask = stream.Signal.Task;
                        }
                    }
                }
            }

            if (batch is not null)
            {
                foreach (var item in batch)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    yield return item;
                }

                // In polling mode, drain currently available events and complete immediately.
                lock (_gate)
                {
                    if (stream.Mode == SseEventStreamMode.Polling || stream.Evicted)
                    {
                        yield break;
                    }
                }

                continue;
            }

            if (shouldEnd || waitTask is null)
            {
                yield break;
            }

            await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private int EvictExpiredLocked(DateTimeOffset now)
    {
        List<StreamEntry>? expired = null;
        foreach (var entry in _streamsByKey.Values)
        {
            if (now - entry.LastActivityUtc >= _eventTtl)
            {
                expired ??= [];
                expired.Add(entry);
            }
            else
            {
                EvictExpiredEventsFromStreamLocked(entry, now);
            }
        }

        if (expired is null)
        {
            return 0;
        }

        foreach (var entry in expired)
        {
            RemoveStreamLocked(entry);
        }

        return expired.Count;
    }

    private void EvictExpiredEventsFromStreamLocked(StreamEntry entry, DateTimeOffset now)
    {
        while (entry.Events.First is { } oldest && now - oldest.Value.StoredUtc >= _eventTtl)
        {
            var eventId = oldest.Value.Item.EventId;
            entry.Events.RemoveFirst();
            if (eventId is not null)
            {
                _eventIndex.Remove(eventId);
            }
        }
    }

    private void EvictOldestStreamLocked()
    {
        StreamEntry? victim = null;
        foreach (var candidate in _streamsByKey.Values)
        {
            if (victim is null || candidate.LastActivityUtc < victim.LastActivityUtc)
            {
                victim = candidate;
            }
        }

        if (victim is not null)
        {
            RemoveStreamLocked(victim);
        }
    }

    private void RemoveStreamLocked(StreamEntry entry)
    {
        entry.Evicted = true;
        _streamsByKey.Remove(entry.StreamKey);
        while (entry.IndexedEventIds.Count > 0)
        {
            var id = entry.IndexedEventIds.Dequeue();
            _eventIndex.Remove(id);
        }

        entry.Events.Clear();
        var signal = SwapSignalLocked(entry);
        signal.TrySetResult();
    }

    private static TaskCompletionSource SwapSignalLocked(StreamEntry stream)
    {
        var previous = stream.Signal;
        stream.Signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        return previous;
    }

    private static string BuildStreamKey(string sessionId, string streamId) =>
        $"{sessionId}\0{streamId}";

    private static long MeasureSerializedUtf8Bytes(JsonRpcMessage message)
    {
        var counter = new CountingBufferWriter();
        using var writer = new Utf8JsonWriter(counter);
        JsonSerializer.Serialize(writer, message, McpJsonUtilities.DefaultOptions);
        writer.Flush();
        return counter.TotalBytes;
    }

    private sealed class CountingBufferWriter : IBufferWriter<byte>
    {
        private byte[] _scratch = new byte[1024];

        public long TotalBytes { get; private set; }

        public void Advance(int count) => TotalBytes += count;

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            return _scratch;
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            return _scratch;
        }

        private void EnsureCapacity(int sizeHint)
        {
            var needed = Math.Max(sizeHint, 256);
            if (_scratch.Length < needed)
            {
                _scratch = new byte[Math.Max(needed, _scratch.Length * 2)];
            }
        }
    }

    private sealed record StoredEvent(long Sequence, SseItem<JsonRpcMessage?> Item, DateTimeOffset StoredUtc);
    private sealed record EventIndexEntry(StreamEntry Stream, long Sequence);

    private sealed class StreamEntry(
        string streamKey,
        string sessionId,
        string streamId,
        string streamToken,
        SseEventStreamMode mode,
        DateTimeOffset createdUtc)
    {
        public string StreamKey { get; } = streamKey;
        public string SessionId { get; } = sessionId;
        public string StreamId { get; } = streamId;
        public string StreamToken { get; } = streamToken;
        public SseEventStreamMode Mode { get; set; } = mode;
        public DateTimeOffset LastActivityUtc { get; set; } = createdUtc;
        public long NextSequence { get; set; }
        public bool WriterDisposed { get; set; }
        public bool Evicted { get; set; }
        public LinkedList<StoredEvent> Events { get; } = new();
        public Queue<string> IndexedEventIds { get; } = new();
        public TaskCompletionSource Signal { get; set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class BoundedWriter(
        BoundedSseEventStreamStore store,
        StreamEntry stream) : ISseEventStreamWriter
    {
        public ValueTask SetModeAsync(SseEventStreamMode mode, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            store.SetModeInternal(stream, mode);
            return ValueTask.CompletedTask;
        }

        public ValueTask<SseItem<JsonRpcMessage?>> WriteEventAsync(
            SseItem<JsonRpcMessage?> sseItem,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(store.WriteEventInternal(stream, sseItem));
        }

        public ValueTask DisposeAsync()
        {
            store.CompleteWriterInternal(stream);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class BoundedReader(
        BoundedSseEventStreamStore store,
        StreamEntry stream,
        long afterSequence) : ISseEventStreamReader
    {
        public string SessionId => stream.SessionId;
        public string StreamId => stream.StreamId;

        public IAsyncEnumerable<SseItem<JsonRpcMessage?>> ReadEventsAsync(CancellationToken cancellationToken = default) =>
            store.ReadEventsInternalAsync(stream, afterSequence, cancellationToken);
    }
}
