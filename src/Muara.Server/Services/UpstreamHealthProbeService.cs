using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;

namespace Muara.Server.Services;

/// <summary>
/// Periodically refreshes upstream tool catalogs, relays <c>CatalogChanged</c> and <c>upstream_health</c>
/// events to SSE subscribers, and runs hourly retention pruning of expired auth codes, sessions, and audit logs.
/// </summary>
public sealed class UpstreamHealthProbeService(
    IToolCatalogAggregator catalogAggregator,
    IDbContextFactory<MuaraDbContext> dbContextFactory,
    AdminEventBroadcaster eventBroadcaster,
    McpSessionRegistry sessionRegistry,
    IOptions<MuaraOptions> options,
    ILogger<UpstreamHealthProbeService> logger,
    IGatewaySettingsProvider? settingsProvider = null) : BackgroundService
{
    private const int PruneBatchSize = 500;
    private static readonly TimeSpan PruneInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan AuthCodeRetention = TimeSpan.FromDays(1);
    private static readonly TimeSpan OAuthTokenRetention = TimeSpan.FromDays(1);
    private static readonly TimeSpan AdminSessionRetention = TimeSpan.FromDays(7);
    private static readonly TimeSpan AuditLogRetention = TimeSpan.FromDays(30);

    private DateTimeOffset _lastPruneUtc = DateTimeOffset.MinValue;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var waitGate = new Lock();
        CancellationTokenSource? activeWaitCts = null;
        var currentIntervalSeconds = ResolveIntervalSeconds();
        var pendingImmediateCycle = false;
        var disposed = false;

        var timer = new PeriodicTimer(TimeSpan.FromSeconds(currentIntervalSeconds));

        void OnCatalogChanged(object? sender, string upstreamSlug)
        {
            try
            {
                eventBroadcaster.Publish("catalog_changed", new { upstreamSlug });
            }
            catch (Exception ex)
            {
                logger.LogDebug("Failed to publish catalog_changed event ({ExceptionType}).", ex.GetType().Name);
            }
        }

        void OnSettingsChanged(GatewaySettingsSnapshot snapshot)
        {
            var nextInterval = Math.Max(ServerConstants.MinHealthProbeIntervalSeconds, snapshot.HealthProbeIntervalSeconds);
            lock (waitGate)
            {
                if (disposed || nextInterval == currentIntervalSeconds)
                {
                    return;
                }

                var shrank = nextInterval < currentIntervalSeconds;
                currentIntervalSeconds = nextInterval;
                timer.Period = TimeSpan.FromSeconds(nextInterval);
                if (shrank)
                {
                    pendingImmediateCycle = true;
                }

                try
                {
                    activeWaitCts?.Cancel();
                }
                catch (ObjectDisposedException)
                {
                    // Loop already exited wait scope.
                }
            }
        }

        try
        {
            catalogAggregator.CatalogChanged += OnCatalogChanged;
            if (settingsProvider is not null)
            {
                settingsProvider.Changed += OnSettingsChanged;
            }

            // Initial non-blocking warm probe on startup.
            await RunCycleAsync(stoppingToken).ConfigureAwait(false);

            while (!stoppingToken.IsCancellationRequested)
            {
                CancellationTokenSource waitCts;
                lock (waitGate)
                {
                    waitCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                    activeWaitCts = waitCts;
                }

                var wokeForSettings = false;
                var runImmediate = false;
                try
                {
                    var ticked = await timer.WaitForNextTickAsync(waitCts.Token).ConfigureAwait(false);
                    if (!ticked)
                    {
                        break;
                    }

                    lock (waitGate)
                    {
                        pendingImmediateCycle = false;
                    }
                }
                catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
                {
                    wokeForSettings = true;
                    lock (waitGate)
                    {
                        runImmediate = pendingImmediateCycle;
                        pendingImmediateCycle = false;
                    }
                }
                finally
                {
                    lock (waitGate)
                    {
                        if (ReferenceEquals(activeWaitCts, waitCts))
                        {
                            activeWaitCts = null;
                        }
                    }

                    waitCts.Dispose();
                }

                if (wokeForSettings && !runImmediate)
                {
                    continue;
                }

                await RunCycleAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Graceful shutdown.
        }
        finally
        {
            if (settingsProvider is not null)
            {
                settingsProvider.Changed -= OnSettingsChanged;
            }

            catalogAggregator.CatalogChanged -= OnCatalogChanged;

            lock (waitGate)
            {
                disposed = true;
                timer.Dispose();
            }
        }
    }

    private int ResolveIntervalSeconds() =>
        Math.Max(
            ServerConstants.MinHealthProbeIntervalSeconds,
            settingsProvider?.Current.HealthProbeIntervalSeconds ?? options.Value.Proxy.HealthProbeIntervalSeconds);

    private async Task RunCycleAsync(CancellationToken ct)
    {
        try
        {
            var bootIdleMinutes = settingsProvider?.Current.BootSessionIdleMinutes ??
                                  Math.Max(1, options.Value.Proxy.SessionIdleMinutes);
            sessionRegistry.EvictIdleSessions(TimeSpan.FromMinutes(bootIdleMinutes));
            await catalogAggregator.RefreshAllAsync(ct).ConfigureAwait(false);
            eventBroadcaster.Publish("upstream_health", new
            {
                checkedUtc = DateTimeOffset.UtcNow
            });
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogDebug("Upstream health probe cycle failed ({ExceptionType}).", ex.GetType().Name);
        }

        var now = DateTimeOffset.UtcNow;
        if (_lastPruneUtc == DateTimeOffset.MinValue || now - _lastPruneUtc >= PruneInterval)
        {
            _lastPruneUtc = now;
            await PruneExpiredRecordsAsync(now, ct).ConfigureAwait(false);
        }
    }

    internal async Task PruneExpiredRecordsAsync(DateTimeOffset nowUtc, CancellationToken ct)
    {
        try
        {
            var authCodeCutoff = nowUtc - AuthCodeRetention;
            var oauthTokenCutoff = nowUtc - OAuthTokenRetention;
            var sessionCutoff = nowUtc - AdminSessionRetention;
            var auditCutoff = nowUtc - AuditLogRetention;

            await using var db = await dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);

            var expiredCodeHashes = (await db.OAuthAuthCodes
                    .AsNoTracking()
                    .OrderBy(c => c.ExpiresUtc)
                    .Take(PruneBatchSize)
                    .Select(c => new { c.CodeHash, c.ExpiresUtc })
                    .ToListAsync(ct)
                    .ConfigureAwait(false))
                .Where(c => IsOlderThan(c.ExpiresUtc, authCodeCutoff))
                .Select(c => c.CodeHash)
                .ToList();

            if (expiredCodeHashes.Count > 0)
            {
                await db.OAuthAuthCodes
                    .Where(c => expiredCodeHashes.Contains(c.CodeHash))
                    .ExecuteDeleteAsync(ct)
                    .ConfigureAwait(false);
            }

            var expiredSessionHashes = (await db.AdminSessions
                    .AsNoTracking()
                    .OrderBy(s => s.ExpiresUtc)
                    .Take(PruneBatchSize)
                    .Select(s => new { s.SessionHash, s.ExpiresUtc, s.RevokedUtc })
                    .ToListAsync(ct)
                    .ConfigureAwait(false))
                .Where(s => IsOlderThan(s.ExpiresUtc, sessionCutoff) ||
                            (s.RevokedUtc is not null && IsOlderThan(s.RevokedUtc, sessionCutoff)))
                .Select(s => s.SessionHash)
                .ToList();

            if (expiredSessionHashes.Count > 0)
            {
                await db.AdminSessions
                    .Where(s => expiredSessionHashes.Contains(s.SessionHash))
                    .ExecuteDeleteAsync(ct)
                    .ConfigureAwait(false);
            }

            var expiredAuditIds = (await db.AuditLogs
                    .AsNoTracking()
                    .OrderBy(a => a.TimestampUtc)
                    .Take(PruneBatchSize * 2)
                    .Select(a => new { a.Id, a.TimestampUtc })
                    .ToListAsync(ct)
                    .ConfigureAwait(false))
                .Where(a => IsOlderThan(a.TimestampUtc, auditCutoff))
                .Select(a => a.Id)
                .ToList();

            if (expiredAuditIds.Count > 0)
            {
                await db.AuditLogs
                    .Where(a => expiredAuditIds.Contains(a.Id))
                    .ExecuteDeleteAsync(ct)
                    .ConfigureAwait(false);
            }

            var expiredDynamicClientIds = (await db.OAuthClients
                    .AsNoTracking()
                    .Where(c => c.IsDynamic && c.ExpiresUtc != null)
                    .OrderBy(c => c.ExpiresUtc)
                    .Take(PruneBatchSize)
                    .Select(c => new { c.ClientId, c.ExpiresUtc })
                    .ToListAsync(ct)
                    .ConfigureAwait(false))
                .Where(c => c.ExpiresUtc is not null && IsOlderThan(c.ExpiresUtc, nowUtc))
                .Select(c => c.ClientId)
                .ToList();

            if (expiredDynamicClientIds.Count > 0)
            {
                await db.OAuthClients
                    .Where(c => c.IsDynamic && expiredDynamicClientIds.Contains(c.ClientId))
                    .ExecuteDeleteAsync(ct)
                    .ConfigureAwait(false);
            }

            // Prune expired or revoked oauth_tokens for ALL clients (including static clients) past retention.
            var revokedTokenHashes = (await db.OAuthTokens
                    .AsNoTracking()
                    .Where(t => t.RevokedUtc != null)
                    .OrderBy(t => t.RevokedUtc)
                    .Take(PruneBatchSize)
                    .Select(t => new { t.TokenHash, t.RevokedUtc })
                    .ToListAsync(ct)
                    .ConfigureAwait(false))
                .Where(t => t.RevokedUtc is not null && IsOlderThan(t.RevokedUtc, oauthTokenCutoff))
                .Select(t => t.TokenHash)
                .ToList();

            if (revokedTokenHashes.Count > 0)
            {
                await db.OAuthTokens
                    .Where(t => t.RevokedUtc != null && revokedTokenHashes.Contains(t.TokenHash))
                    .ExecuteDeleteAsync(ct)
                    .ConfigureAwait(false);
            }

            var expiredTokenHashes = (await db.OAuthTokens
                    .AsNoTracking()
                    .OrderBy(t => t.ExpiresUtc)
                    .Take(PruneBatchSize)
                    .Select(t => new { t.TokenHash, t.ExpiresUtc })
                    .ToListAsync(ct)
                    .ConfigureAwait(false))
                .Where(t => IsOlderThan(t.ExpiresUtc, oauthTokenCutoff))
                .Select(t => t.TokenHash)
                .ToList();

            if (expiredTokenHashes.Count > 0)
            {
                await db.OAuthTokens
                    .Where(t => expiredTokenHashes.Contains(t.TokenHash))
                    .ExecuteDeleteAsync(ct)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogDebug("Retention prune skipped ({ExceptionType}).", ex.GetType().Name);
        }
    }

    private static bool IsOlderThan(string rawUtc, DateTimeOffset cutoff) =>
        DateTimeOffset.TryParse(rawUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed) &&
        parsed < cutoff;
}
