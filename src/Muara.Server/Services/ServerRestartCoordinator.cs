using Microsoft.Extensions.Hosting;

namespace Muara.Server.Services;

public enum RestartReservationOutcome
{
    Reserved,
    AlreadyInProgress,
    CooldownActive,
    ShuttingDown
}

public readonly record struct RestartReservationResult(
    RestartReservationOutcome Outcome,
    int RetryAfterSeconds,
    int RestartAfterMs);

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
    private DateTimeOffset? _previousLastAcceptedUtc;
    private bool _restartRequested;
    private bool _stopScheduled;
    private bool _processShuttingDown;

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

    public bool IsProcessShuttingDown
    {
        get
        {
            lock (_gate)
            {
                return _processShuttingDown;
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
            _stopScheduled = false;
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

    /// <summary>
    /// Marks the entire process as terminating (for example on SIGTERM/SIGINT) so an in-flight
    /// restart window exits cleanly instead of booting a new host instance.
    /// </summary>
    public void MarkProcessShuttingDown()
    {
        IHostApplicationLifetime? lifetime;
        lock (_gate)
        {
            _processShuttingDown = true;
            _restartRequested = false;
            _stopScheduled = false;
            lifetime = _activeLifetime;
        }

        if (lifetime is not null)
        {
            try
            {
                lifetime.StopApplication();
            }
            catch
            {
                // Lifetime may already be disposed during shutdown.
            }
        }
    }

    public RestartReservationResult ReserveRestart()
    {
        lock (_gate)
        {
            if (_processShuttingDown)
            {
                return new RestartReservationResult(RestartReservationOutcome.ShuttingDown, 0, 0);
            }

            var now = _timeProvider.GetUtcNow();

            if (_restartRequested)
            {
                return new RestartReservationResult(
                    RestartReservationOutcome.AlreadyInProgress,
                    ComputeRemainingCooldownSeconds(now),
                    0);
            }

            if (_lastAcceptedUtc is { } lastAccepted && _cooldown > TimeSpan.Zero)
            {
                var elapsed = now - lastAccepted;
                if (elapsed < _cooldown)
                {
                    var retryAfter = Math.Max(1, (int)Math.Ceiling((_cooldown - elapsed).TotalSeconds));
                    return new RestartReservationResult(RestartReservationOutcome.CooldownActive, retryAfter, 0);
                }
            }

            _previousLastAcceptedUtc = _lastAcceptedUtc;
            _lastAcceptedUtc = now;
            _restartRequested = true;
            _stopScheduled = false;
            return new RestartReservationResult(
                RestartReservationOutcome.Reserved,
                0,
                (int)_flushDelay.TotalMilliseconds);
        }
    }

    public bool TryReserveRestart(out int retryAfterSeconds, out int restartAfterMs)
    {
        var result = ReserveRestart();
        retryAfterSeconds = result.RetryAfterSeconds;
        restartAfterMs = result.RestartAfterMs;
        return result.Outcome == RestartReservationOutcome.Reserved;
    }

    /// <summary>
    /// Rolls back a reserved restart slot if an operation before host stop (such as audit persistence)
    /// is canceled or throws, preventing a permanently wedged restart state.
    /// </summary>
    public void ReleaseReservedRestart()
    {
        lock (_gate)
        {
            if (!_restartRequested || _stopScheduled)
            {
                return;
            }

            _restartRequested = false;
            _lastAcceptedUtc = _previousLastAcceptedUtc;
            _previousLastAcceptedUtc = null;
        }
    }

    public void ScheduleHostStop()
    {
        IHostApplicationLifetime? lifetime;
        lock (_gate)
        {
            if (_processShuttingDown || !_restartRequested || _stopScheduled)
            {
                return;
            }

            _stopScheduled = true;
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
            if (_processShuttingDown)
            {
                _restartRequested = false;
                _stopScheduled = false;
                return false;
            }

            var requested = _restartRequested;
            _restartRequested = false;
            _stopScheduled = false;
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
