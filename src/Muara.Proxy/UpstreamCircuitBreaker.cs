using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Contracts;

namespace Muara.Proxy;

public sealed class UpstreamCircuitBreaker : IUpstreamCircuitBreaker
{
    private readonly ConcurrentDictionary<string, CircuitEntry> _entries = new(StringComparer.Ordinal);
    private readonly int _failureThreshold;
    private readonly TimeSpan _cooldown;
    private readonly Func<DateTimeOffset> _utcNow;

    public UpstreamCircuitBreaker(
        IOptions<MuaraOptions> options,
        Func<DateTimeOffset>? utcNowProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        var proxyOptions = options.Value.Proxy;
        _failureThreshold = Math.Max(1, proxyOptions.CircuitBreakerFailureThreshold);
        _cooldown = TimeSpan.FromSeconds(Math.Max(1, proxyOptions.CircuitBreakerCooldownSeconds));
        _utcNow = utcNowProvider ?? (() => DateTimeOffset.UtcNow);
    }

    public bool CanAttempt(string upstreamSlug)
    {
        if (!_entries.TryGetValue(upstreamSlug, out var entry))
        {
            return true;
        }

        lock (entry.Sync)
        {
            if (entry.Paused)
            {
                return false;
            }

            if (entry.ConsecutiveFailures < _failureThreshold)
            {
                return true;
            }

            return entry.NextRetryUtc is null || _utcNow() >= entry.NextRetryUtc.Value;
        }
    }

    public void RecordSuccess(string upstreamSlug)
    {
        var entry = _entries.GetOrAdd(upstreamSlug, static _ => new CircuitEntry());
        var now = _utcNow();
        lock (entry.Sync)
        {
            entry.ConsecutiveFailures = 0;
            entry.LastCheckedUtc = now;
            entry.NextRetryUtc = null;
            entry.LastError = null;
            entry.HealthState = entry.Paused
                ? MuaraConstants.HealthStates.Paused
                : MuaraConstants.HealthStates.Online;
        }
    }

    public void RecordFailure(string upstreamSlug, string errorCode)
    {
        var entry = _entries.GetOrAdd(upstreamSlug, static _ => new CircuitEntry());
        var now = _utcNow();
        lock (entry.Sync)
        {
            entry.ConsecutiveFailures++;
            entry.LastCheckedUtc = now;
            entry.LastError = errorCode;

            if (entry.Paused)
            {
                entry.HealthState = MuaraConstants.HealthStates.Paused;
                entry.NextRetryUtc = null;
                return;
            }

            if (entry.ConsecutiveFailures >= _failureThreshold)
            {
                entry.HealthState = MuaraConstants.HealthStates.Offline;
                entry.NextRetryUtc = now.Add(_cooldown);
            }
            else
            {
                entry.HealthState = MuaraConstants.HealthStates.Degraded;
                entry.NextRetryUtc = null;
            }
        }
    }

    public void SetPaused(string upstreamSlug, bool paused)
    {
        var entry = _entries.GetOrAdd(upstreamSlug, static _ => new CircuitEntry());
        var now = _utcNow();
        lock (entry.Sync)
        {
            entry.Paused = paused;
            entry.LastCheckedUtc = now;
            if (paused)
            {
                entry.HealthState = MuaraConstants.HealthStates.Paused;
                entry.NextRetryUtc = null;
            }
            else
            {
                entry.ConsecutiveFailures = 0;
                entry.NextRetryUtc = null;
                entry.LastError = null;
                entry.HealthState = MuaraConstants.HealthStates.Unknown;
            }
        }
    }

    public void Remove(string upstreamSlug)
    {
        _entries.TryRemove(upstreamSlug, out _);
    }

    public CircuitBreakerSnapshot GetSnapshot(string upstreamSlug)
    {
        if (!_entries.TryGetValue(upstreamSlug, out var entry))
        {
            return new CircuitBreakerSnapshot(
                upstreamSlug,
                MuaraConstants.HealthStates.Unknown,
                0,
                null,
                null,
                null);
        }

        lock (entry.Sync)
        {
            return new CircuitBreakerSnapshot(
                upstreamSlug,
                entry.HealthState,
                entry.ConsecutiveFailures,
                entry.LastCheckedUtc,
                entry.NextRetryUtc,
                entry.LastError);
        }
    }

    public IReadOnlyDictionary<string, CircuitBreakerSnapshot> GetAllSnapshots()
    {
        var result = new Dictionary<string, CircuitBreakerSnapshot>(StringComparer.Ordinal);
        foreach (var kvp in _entries)
        {
            result[kvp.Key] = GetSnapshot(kvp.Key);
        }

        return result;
    }

    private sealed class CircuitEntry
    {
        public object Sync { get; } = new();
        public bool Paused { get; set; }
        public int ConsecutiveFailures { get; set; }
        public string HealthState { get; set; } = MuaraConstants.HealthStates.Unknown;
        public DateTimeOffset? LastCheckedUtc { get; set; }
        public DateTimeOffset? NextRetryUtc { get; set; }
        public string? LastError { get; set; }
    }
}
