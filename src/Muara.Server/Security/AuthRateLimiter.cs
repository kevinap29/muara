using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Muara.Core.Common;

namespace Muara.Server.Security;

/// <summary>
/// Bounded, thread-safe pre-SQLite per-IP failure rate limiter for passphrase consent and admin login.
/// </summary>
public sealed class AuthRateLimiter
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, WindowEntry> _buckets = new(StringComparer.Ordinal);
    private readonly Func<int> _maxFailuresProvider;
    private readonly TimeSpan _window;
    private readonly int _maxBuckets;
    private readonly TimeProvider _timeProvider;

    public AuthRateLimiter(IOptions<MuaraOptions> options, TimeProvider? timeProvider = null)
        : this(
            maxFailures: Math.Max(1, options.Value.Auth.ConsentMaxFailures),
            window: TimeSpan.FromSeconds(ServerConstants.RateLimitWindowSeconds),
            maxBuckets: ServerConstants.MaxRateLimiterBuckets,
            timeProvider: timeProvider)
    {
    }

    public AuthRateLimiter(
        int maxFailures,
        TimeSpan window,
        int maxBuckets = ServerConstants.MaxRateLimiterBuckets,
        TimeProvider? timeProvider = null)
        : this(
            maxFailuresProvider: BuildStaticLimitProvider(maxFailures),
            window: window,
            maxBuckets: maxBuckets,
            timeProvider: timeProvider)
    {
    }

    public AuthRateLimiter(
        Func<int> maxFailuresProvider,
        TimeSpan window,
        int maxBuckets = ServerConstants.MaxRateLimiterBuckets,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(maxFailuresProvider);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(window, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBuckets, 1);

        _maxFailuresProvider = maxFailuresProvider;
        _window = window;
        _maxBuckets = maxBuckets;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    private static Func<int> BuildStaticLimitProvider(int maxFailures)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxFailures, 1);
        return () => maxFailures;
    }

    private int GetEffectiveLimit() => Math.Max(1, _maxFailuresProvider());

    public int BucketCount
    {
        get
        {
            lock (_gate)
            {
                return _buckets.Count;
            }
        }
    }

    public bool IsRateLimited(string ipKey, out int retryAfterSeconds)
    {
        var key = NormalizeKey(ipKey);
        var now = _timeProvider.GetUtcNow();

        lock (_gate)
        {
            if (!_buckets.TryGetValue(key, out var entry))
            {
                retryAfterSeconds = 0;
                return false;
            }

            if (now >= entry.WindowEndUtc)
            {
                _buckets.Remove(key);
                retryAfterSeconds = 0;
                return false;
            }

            if (entry.FailureCount >= GetEffectiveLimit())
            {
                var remaining = entry.WindowEndUtc - now;
                retryAfterSeconds = Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
                return true;
            }

            retryAfterSeconds = 0;
            return false;
        }
    }

    /// <summary>
    /// Records a failed authentication attempt for <paramref name="ipKey"/>.
    /// Returns <c>true</c> if the IP has reached or exceeded the failure threshold.
    /// </summary>
    public bool RecordFailure(string ipKey)
    {
        var key = NormalizeKey(ipKey);
        var now = _timeProvider.GetUtcNow();

        var limit = GetEffectiveLimit();

        lock (_gate)
        {
            if (_buckets.TryGetValue(key, out var existing) && now < existing.WindowEndUtc)
            {
                existing.FailureCount++;
                existing.LastSeenUtc = now;
                return existing.FailureCount >= limit;
            }

            if (_buckets.Count >= _maxBuckets && !_buckets.ContainsKey(key))
            {
                EvictExpiredAndEnsureCapacityLocked(now, limit);
            }

            _buckets[key] = new WindowEntry
            {
                FailureCount = 1,
                WindowEndUtc = now.Add(_window),
                LastSeenUtc = now
            };

            return 1 >= limit;
        }
    }

    /// <summary>
    /// Atomically reserves an attempt slot before expensive PBKDF2 verification to eliminate
    /// concurrent TOCTOU bypass bursts from a single IP. Call <see cref="Reset"/> on auth success
    /// or <see cref="ReleaseAttempt"/> if the request fails validation before credential check.
    /// </summary>
    public bool TryReserveAttempt(string ipKey, out int retryAfterSeconds)
    {
        var key = NormalizeKey(ipKey);
        var now = _timeProvider.GetUtcNow();

        var limit = GetEffectiveLimit();

        lock (_gate)
        {
            if (_buckets.TryGetValue(key, out var existing) && now < existing.WindowEndUtc)
            {
                if (existing.FailureCount >= limit)
                {
                    var remaining = existing.WindowEndUtc - now;
                    retryAfterSeconds = Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
                    return false;
                }

                existing.FailureCount++;
                existing.LastSeenUtc = now;
                retryAfterSeconds = 0;
                return true;
            }

            if (_buckets.Count >= _maxBuckets && !_buckets.ContainsKey(key))
            {
                EvictExpiredAndEnsureCapacityLocked(now, limit);
            }

            _buckets[key] = new WindowEntry
            {
                FailureCount = 1,
                WindowEndUtc = now.Add(_window),
                LastSeenUtc = now
            };

            retryAfterSeconds = 0;
            return true;
        }
    }

    public void ReleaseAttempt(string ipKey)
    {
        var key = NormalizeKey(ipKey);
        lock (_gate)
        {
            if (!_buckets.TryGetValue(key, out var existing))
            {
                return;
            }

            existing.FailureCount--;
            if (existing.FailureCount <= 0)
            {
                _buckets.Remove(key);
            }
        }
    }

    public void Reset(string ipKey)
    {
        var key = NormalizeKey(ipKey);
        lock (_gate)
        {
            _buckets.Remove(key);
        }
    }

    private void EvictExpiredAndEnsureCapacityLocked(DateTimeOffset now, int maxFailures)
    {
        List<string>? expired = null;
        string? oldestUnlockedKey = null;
        var oldestUnlockedSeen = DateTimeOffset.MaxValue;
        string? oldestLockedKey = null;
        var oldestLockedSeen = DateTimeOffset.MaxValue;

        foreach (var (key, entry) in _buckets)
        {
            if (now >= entry.WindowEndUtc)
            {
                expired ??= [];
                expired.Add(key);
                continue;
            }

            if (entry.FailureCount < maxFailures)
            {
                if (entry.LastSeenUtc < oldestUnlockedSeen)
                {
                    oldestUnlockedSeen = entry.LastSeenUtc;
                    oldestUnlockedKey = key;
                }
            }
            else if (entry.LastSeenUtc < oldestLockedSeen)
            {
                oldestLockedSeen = entry.LastSeenUtc;
                oldestLockedKey = key;
            }
        }

        if (expired is not null)
        {
            foreach (var key in expired)
            {
                _buckets.Remove(key);
            }
        }

        if (_buckets.Count < _maxBuckets)
        {
            return;
        }

        // Never evict an actively locked-out bucket before expired or unlocked buckets.
        var victimKey = oldestUnlockedKey ?? oldestLockedKey;
        if (victimKey is not null)
        {
            _buckets.Remove(victimKey);
        }
    }

    private static string NormalizeKey(string? ipKey) =>
        string.IsNullOrWhiteSpace(ipKey) ? "unknown" : ipKey.Trim();

    private sealed class WindowEntry
    {
        public int FailureCount { get; set; }
        public DateTimeOffset WindowEndUtc { get; set; }
        public DateTimeOffset LastSeenUtc { get; set; }
    }
}

/// <summary>
/// Dedicated per-IP rate limiter for RFC 7591 dynamic client registration (<c>POST /oauth/register</c>).
/// Independent of <see cref="AuthRateLimiter"/> and intentionally omits <c>Reset</c> so successful
/// <c>201 Created</c> registrations continue counting toward the per-minute IP bucket.
/// </summary>
public sealed class DcrRateLimiter
{
    private readonly AuthRateLimiter _inner;

    [ActivatorUtilitiesConstructor]
    public DcrRateLimiter(
        IOptions<MuaraOptions> options,
        IGatewaySettingsProvider? settingsProvider = null)
        : this(
            maxRequestsProvider: () => Math.Max(
                1,
                settingsProvider?.Current.DcrRateLimitPerMinute ?? options.Value.Auth.DcrRateLimitPerMinute),
            window: TimeSpan.FromSeconds(ServerConstants.RateLimitWindowSeconds),
            maxBuckets: ServerConstants.MaxRateLimiterBuckets,
            timeProvider: null)
    {
    }

    public DcrRateLimiter(IOptions<MuaraOptions> options, TimeProvider timeProvider)
        : this(
            maxRequestsPerWindow: Math.Max(1, options.Value.Auth.DcrRateLimitPerMinute),
            window: TimeSpan.FromSeconds(ServerConstants.RateLimitWindowSeconds),
            maxBuckets: ServerConstants.MaxRateLimiterBuckets,
            timeProvider: timeProvider)
    {
    }

    public DcrRateLimiter(
        int maxRequestsPerWindow,
        TimeSpan window,
        int maxBuckets = ServerConstants.MaxRateLimiterBuckets,
        TimeProvider? timeProvider = null)
    {
        _inner = new AuthRateLimiter(maxRequestsPerWindow, window, maxBuckets, timeProvider);
    }

    public DcrRateLimiter(
        Func<int> maxRequestsProvider,
        TimeSpan window,
        int maxBuckets = ServerConstants.MaxRateLimiterBuckets,
        TimeProvider? timeProvider = null)
    {
        _inner = new AuthRateLimiter(maxRequestsProvider, window, maxBuckets, timeProvider);
    }

    public int BucketCount => _inner.BucketCount;

    public bool TryReserveAttempt(string ipKey, out int retryAfterSeconds) =>
        _inner.TryReserveAttempt(ipKey, out retryAfterSeconds);
}

/// <summary>
/// Dedicated per-IP rate limiter for public <c>GET /mcp/{profile?}</c> SSE reconnects,
/// compensating for the loss of HTTP/2 backpressure when <c>EventStreamStore</c> is enabled.
/// </summary>
public sealed class McpGetRateLimiter
{
    private readonly AuthRateLimiter _inner;

    [ActivatorUtilitiesConstructor]
    public McpGetRateLimiter()
        : this(
            maxRequestsPerWindow: ServerConstants.PublicMcpGetRateLimitPerMinute,
            window: TimeSpan.FromSeconds(ServerConstants.RateLimitWindowSeconds),
            maxBuckets: ServerConstants.MaxRateLimiterBuckets,
            timeProvider: null)
    {
    }

    public McpGetRateLimiter(
        int maxRequestsPerWindow,
        TimeSpan window,
        int maxBuckets = ServerConstants.MaxRateLimiterBuckets,
        TimeProvider? timeProvider = null)
    {
        _inner = new AuthRateLimiter(maxRequestsPerWindow, window, maxBuckets, timeProvider);
    }

    public int BucketCount => _inner.BucketCount;

    public bool TryReserveAttempt(string ipKey, out int retryAfterSeconds) =>
        _inner.TryReserveAttempt(ipKey, out retryAfterSeconds);
}
