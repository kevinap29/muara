using Microsoft.Extensions.Hosting;

namespace Muara.Server.Services;

/// <summary>
/// Coordinates graceful in-process host reload across <c>WebApplication</c> instances in <c>serve</c> mode,
/// enforcing a cross-restart cooldown without spawning child processes.
/// </summary>
public sealed class ServerRestartCoordinator
{
    private readonly Lock _gate = new();
    private readonly TimeSpan _cooldown;
    private readonly TimeSpan _flushDelay;
    private readonly TimeProvider _timeProvider;

    private IHostApplicationLifetime? _activeLifetime;
    private DateTimeOffset? _lastAcceptedUtc;
    private bool _restartRequested;

    public ServerRestartCoordinator(
        TimeSpan? cooldown = null,
        TimeSpan? flushDelay = null,
        TimeProvider? timeProvider = null)
    {
        _cooldown = cooldown ?? TimeSpan.FromSeconds(ServerConstants.SystemRestartCooldownSeconds);
        if (_cooldown < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(cooldown), "Cooldown must be non-negative.");
        }

        _flushDelay = flushDelay ?? TimeSpan.FromMilliseconds(ServerConstants.SystemRestartFlushDelayMs);
        if (_flushDelay < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(flushDelay), "Flush delay must be non-negative.");
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public bool IsRestartRequested
    {
        get
        {
            lock (_gate)
            {
                return _restartRequested;
            }
        }
    }

    public void AttachLifetime(IHostApplicationLifetime lifetime)
    {
        ArgumentNullException.ThrowIfNull(lifetime);
        lock (_gate)
        {
            _activeLifetime = lifetime;
            _restartRequested = false;
        }
    }

    public void DetachLifetime(IHostApplicationLifetime lifetime)
    {
        ArgumentNullException.ThrowIfNull(lifetime);
        lock (_gate)
        {
            if (ReferenceEquals(_activeLifetime, lifetime))
            {
                _activeLifetime = null;
            }
        }
    }

    public bool TryReserveRestart(out int retryAfterSeconds, out int restartAfterMs)
    {
        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();

            if (_restartRequested)
            {
                retryAfterSeconds = ComputeRemainingCooldownSeconds(now);
                restartAfterMs = 0;
                return false;
            }

            if (_lastAcceptedUtc is { } lastAccepted && _cooldown > TimeSpan.Zero)
            {
                var elapsed = now - lastAccepted;
                if (elapsed < _cooldown)
                {
                    retryAfterSeconds = Math.Max(1, (int)Math.Ceiling((_cooldown - elapsed).TotalSeconds));
                    restartAfterMs = 0;
                    return false;
                }
            }

            _lastAcceptedUtc = now;
            _restartRequested = true;
            retryAfterSeconds = 0;
            restartAfterMs = (int)_flushDelay.TotalMilliseconds;
            return true;
        }
    }

    public void ScheduleHostStop()
    {
        IHostApplicationLifetime? lifetime;
        lock (_gate)
        {
            lifetime = _activeLifetime;
        }

        if (lifetime is null)
        {
            return;
        }

        var delay = _flushDelay;
        _ = Task.Run(async () =>
        {
            try
            {
                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay).ConfigureAwait(false);
                }

                lifetime.StopApplication();
            }
            catch
            {
                // Host lifetime may already be disposed during concurrent shutdown.
            }
        });
    }

    public bool ConsumeRestartRequested()
    {
        lock (_gate)
        {
            var requested = _restartRequested;
            _restartRequested = false;
            return requested;
        }
    }

    private int ComputeRemainingCooldownSeconds(DateTimeOffset now)
    {
        if (_lastAcceptedUtc is { } lastAccepted && _cooldown > TimeSpan.Zero)
        {
            var remaining = _cooldown - (now - lastAccepted);
            if (remaining > TimeSpan.Zero)
            {
                return Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
            }
        }

        return Math.Max(1, (int)Math.Ceiling(_cooldown.TotalSeconds));
    }
}
