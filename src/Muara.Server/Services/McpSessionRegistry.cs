using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Muara.Core.Contracts;
using Muara.Core.Data;

namespace Muara.Server.Services;

/// <summary>
/// Tracks active stateful <see cref="McpServer"/> sessions keyed by session ID and bound profile slug.
/// Enforces cross-profile <c>Mcp-Session-Id</c> anti-reuse and dispatches non-blocking
/// <c>notifications/tools/list_changed</c> notifications when the catalog changes.
/// </summary>
public sealed class McpSessionRegistry : IDisposable
{
    private static readonly TimeSpan PerSessionNotificationTimeout = TimeSpan.FromSeconds(5);

    private readonly ConcurrentDictionary<string, TrackedSession> _sessions = new(StringComparer.Ordinal);
    private readonly IDbContextFactory<MuaraDbContext> _dbContextFactory;
    private readonly IToolCatalogAggregator _catalogAggregator;
    private readonly ILogger<McpSessionRegistry> _logger;
    private readonly CancellationTokenSource _disposeCts = new();
    private int _disposed;

    public McpSessionRegistry(
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        IToolCatalogAggregator catalogAggregator,
        ILogger<McpSessionRegistry> logger)
    {
        _dbContextFactory = dbContextFactory;
        _catalogAggregator = catalogAggregator;
        _logger = logger;
        _catalogAggregator.CatalogChanged += OnCatalogChanged;
    }

    public int ActiveSessionCount => _sessions.Count;

    /// <summary>
    /// Pre-binds a newly created <c>Mcp-Session-Id</c> (for example from an <c>initialize</c> response)
    /// to <paramref name="profileSlug"/> before the first <c>tools/list</c> or <c>tools/call</c> arrives.
    /// </summary>
    public bool BindSessionProfile(string sessionId, string profileSlug)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || string.IsNullOrWhiteSpace(profileSlug))
        {
            return false;
        }

        if (_sessions.TryGetValue(sessionId, out var existing))
        {
            if (!string.Equals(existing.ProfileSlug, profileSlug, StringComparison.Ordinal))
            {
                return false;
            }

            existing.LastSeenUtc = DateTimeOffset.UtcNow;
            return true;
        }

        var candidate = new TrackedSession(sessionId, profileSlug, server: null, DateTimeOffset.UtcNow);
        if (_sessions.TryAdd(sessionId, candidate))
        {
            return true;
        }

        return _sessions.TryGetValue(sessionId, out var raced) &&
               string.Equals(raced.ProfileSlug, profileSlug, StringComparison.Ordinal);
    }

    public bool RegisterOrValidate(string sessionId, string profileSlug, McpServer? server)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || string.IsNullOrWhiteSpace(profileSlug))
        {
            return false;
        }

        if (_sessions.TryGetValue(sessionId, out var existing))
        {
            if (!string.Equals(existing.ProfileSlug, profileSlug, StringComparison.Ordinal))
            {
                return false;
            }

            existing.LastSeenUtc = DateTimeOffset.UtcNow;
            if (server is not null)
            {
                existing.Server = server;
            }

            return true;
        }

        if (server is null)
        {
            return BindSessionProfile(sessionId, profileSlug);
        }

        var candidate = new TrackedSession(sessionId, profileSlug, server, DateTimeOffset.UtcNow);
        if (_sessions.TryAdd(sessionId, candidate))
        {
            return true;
        }

        if (_sessions.TryGetValue(sessionId, out var raced))
        {
            if (!string.Equals(raced.ProfileSlug, profileSlug, StringComparison.Ordinal))
            {
                return false;
            }

            raced.LastSeenUtc = DateTimeOffset.UtcNow;
            raced.Server = server;
            return true;
        }

        return false;
    }

    /// <summary>
    /// Checks whether a known <c>Mcp-Session-Id</c> belongs to <paramref name="profileSlug"/>.
    /// Unknown session IDs return <c>true</c> so the transport handles 404 session recovery normally.
    /// </summary>
    public bool ValidateSessionProfile(string sessionId, string profileSlug)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return true;
        }

        if (!_sessions.TryGetValue(sessionId, out var existing))
        {
            return true;
        }

        if (!string.Equals(existing.ProfileSlug, profileSlug, StringComparison.Ordinal))
        {
            return false;
        }

        existing.LastSeenUtc = DateTimeOffset.UtcNow;
        return true;
    }

    public void Unregister(string sessionId)
    {
        if (!string.IsNullOrWhiteSpace(sessionId))
        {
            _sessions.TryRemove(sessionId, out _);
        }
    }

    public int EvictIdleSessions(TimeSpan idleTimeout)
    {
        if (idleTimeout <= TimeSpan.Zero || _sessions.IsEmpty)
        {
            return 0;
        }

        var cutoff = DateTimeOffset.UtcNow - idleTimeout;
        var evicted = 0;

        foreach (var (sessionId, session) in _sessions)
        {
            if (session.LastSeenUtc < cutoff && _sessions.TryRemove(sessionId, out _))
            {
                evicted++;
            }
        }

        return evicted;
    }

    public async Task NotifyProfilesChangedAsync(IReadOnlyCollection<string> profileSlugs, CancellationToken ct = default)
    {
        if (profileSlugs.Count == 0 || _sessions.IsEmpty)
        {
            return;
        }

        var slugSet = new HashSet<string>(profileSlugs, StringComparer.Ordinal);
        var targets = _sessions.Values
            .Where(s => slugSet.Contains(s.ProfileSlug))
            .ToList();

        await SendToolListChangedAsync(targets, ct).ConfigureAwait(false);
    }

    private void OnCatalogChanged(object? sender, string upstreamSlug)
    {
        if (Volatile.Read(ref _disposed) != 0 || _sessions.IsEmpty)
        {
            return;
        }

        // CatalogChanged fires synchronously inside ToolCatalogAggregator — dispatch off-thread and isolate errors.
        _ = Task.Run(async () =>
        {
            try
            {
                await NotifyUpstreamCatalogChangedAsync(upstreamSlug, _disposeCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_disposeCts.IsCancellationRequested)
            {
                // Host shutting down.
            }
            catch (Exception ex)
            {
                _logger.LogDebug("Catalog change notification dispatch failed ({ExceptionType}).", ex.GetType().Name);
            }
        });
    }

    private async Task NotifyUpstreamCatalogChangedAsync(string upstreamSlug, CancellationToken ct)
    {
        List<TrackedSession> targets;
        await using (var db = await _dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false))
        {
            var upstreamExists = await db.Upstreams
                .AsNoTracking()
                .AnyAsync(u => u.Slug == upstreamSlug, ct)
                .ConfigureAwait(false);

            if (!upstreamExists)
            {
                targets = [.. _sessions.Values];
            }
            else
            {
                var affectedProfiles = await db.ProfileUpstreams
                    .AsNoTracking()
                    .Where(pu => pu.Enabled && pu.Upstream.Slug == upstreamSlug)
                    .Select(pu => pu.Profile.Slug)
                    .ToListAsync(ct)
                    .ConfigureAwait(false);

                var profileSet = new HashSet<string>(affectedProfiles, StringComparer.Ordinal);
                targets = _sessions.Values
                    .Where(s => profileSet.Contains(s.ProfileSlug))
                    .ToList();
            }
        }

        await SendToolListChangedAsync(targets, ct).ConfigureAwait(false);
    }

    private async Task SendToolListChangedAsync(IReadOnlyList<TrackedSession> targets, CancellationToken ct)
    {
        if (targets.Count == 0 || ct.IsCancellationRequested)
        {
            return;
        }

        var tasks = new List<Task>(targets.Count);
        foreach (var session in targets)
        {
            var server = session.Server;
            if (server is null)
            {
                continue;
            }

            tasks.Add(SendSingleNotificationAsync(session, server, ct));
        }

        if (tasks.Count > 0)
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
    }

    private async Task SendSingleNotificationAsync(TrackedSession session, McpServer server, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
        {
            return;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(PerSessionNotificationTimeout);

        try
        {
            await server
                .SendNotificationAsync(NotificationMethods.ToolListChangedNotification, timeoutCts.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Caller/host shutting down.
        }
        catch (Exception ex)
        {
            _logger.LogDebug(
                "Removing unreachable session '{SessionId}' after notification failure ({ExceptionType}).",
                session.SessionId,
                ex.GetType().Name);
            _sessions.TryRemove(session.SessionId, out _);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _catalogAggregator.CatalogChanged -= OnCatalogChanged;
        _disposeCts.Cancel();
        _disposeCts.Dispose();
        _sessions.Clear();
    }

    private sealed class TrackedSession(
        string sessionId,
        string profileSlug,
        McpServer? server,
        DateTimeOffset lastSeenUtc)
    {
        private long _lastSeenTicks = lastSeenUtc.UtcTicks;

        public string SessionId { get; } = sessionId;
        public string ProfileSlug { get; } = profileSlug;
        public McpServer? Server { get; set; } = server;
        public DateTimeOffset LastSeenUtc
        {
            get => new(Interlocked.Read(ref _lastSeenTicks), TimeSpan.Zero);
            set => Interlocked.Exchange(ref _lastSeenTicks, value.UtcTicks);
        }
    }
}
