using System.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Data;

namespace Muara.Server.Services;

/// <summary>
/// Lock-free runtime settings store overlaying SQLite <c>settings</c> rows on top of
/// environment / configuration values and code defaults (<c>default -&gt; env -&gt; db</c>).
/// Never stores or exposes <c>Host.*</c> or <c>Security.*</c> settings.
/// </summary>
public sealed class GatewaySettingsProvider : IGatewaySettingsProvider, IDisposable
{
    private readonly IConfiguration _configuration;
    private readonly IOptions<MuaraOptions> _options;
    private readonly IDbContextFactory<MuaraDbContext> _dbContextFactory;
    private readonly ILogger<GatewaySettingsProvider> _logger;
    private readonly Lock _bootLock = new();
    private readonly SemaphoreSlim _reloadGate = new(1, 1);

    private readonly GatewaySettingsSnapshot _baseSnapshot;
    private GatewaySettingsSnapshot _current;
    private int _bootSessionIdleMinutes;
    private int _bootMaxIdleSessionCount;
    private int _bootLoaded;
    private int _disposed;

    public GatewaySettingsProvider(
        IConfiguration configuration,
        IOptions<MuaraOptions> options,
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        ILogger<GatewaySettingsProvider> logger)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(dbContextFactory);
        ArgumentNullException.ThrowIfNull(logger);

        _configuration = configuration;
        _options = options;
        _dbContextFactory = dbContextFactory;
        _logger = logger;

        _baseSnapshot = BuildBaseSnapshot(configuration, options.Value);
        _bootSessionIdleMinutes = _baseSnapshot.SessionIdleMinutes;
        _bootMaxIdleSessionCount = _baseSnapshot.MaxIdleSessionCount;
        _current = _baseSnapshot;
    }

    public GatewaySettingsSnapshot BaseSnapshot => _baseSnapshot;

    public GatewaySettingsSnapshot Current => Volatile.Read(ref _current);

    public bool HasLoadedFromDatabase => Volatile.Read(ref _bootLoaded) != 0;

    public event Action<GatewaySettingsSnapshot>? Changed;

    public void ApplySnapshot(GatewaySettingsSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Volatile.Write(ref _current, snapshot);
        NotifyChanged(snapshot);
    }

    /// <summary>
    /// Ensures SQLite overrides have been loaded once before <c>HttpServerTransportOptions</c>
    /// resolves during startup in test hosts that invoke <c>app.StartAsync()</c> directly after
    /// <c>InitializeAsync()</c>. Production startup calls <see cref="ReloadAsync"/> asynchronously first.
    /// </summary>
    internal void EnsureBootLoaded()
    {
        if (Volatile.Read(ref _bootLoaded) != 0)
        {
            return;
        }

        GatewaySettingsSnapshot? overlaid = null;
        _reloadGate.Wait();
        try
        {
            lock (_bootLock)
            {
                if (_bootLoaded != 0)
                {
                    return;
                }

                List<SettingEntity> rows;
                try
                {
                    using var db = _dbContextFactory.CreateDbContext();
                    rows = db.Settings.AsNoTracking().ToList();
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(
                        "Runtime settings overlay could not be loaded during boot ({ExceptionType}); using env/default values.",
                        ex.GetType().Name);
                    Volatile.Write(ref _bootLoaded, 1);
                    return;
                }

                overlaid = ApplyDatabaseRows(rows, isBootLoad: true);
                Volatile.Write(ref _current, overlaid);
                Volatile.Write(ref _bootLoaded, 1);
            }
        }
        finally
        {
            _reloadGate.Release();
        }

        if (overlaid is not null)
        {
            NotifyChanged(overlaid);
        }
    }

    public async Task<GatewaySettingsSnapshot> ReloadAsync(CancellationToken ct = default)
    {
        GatewaySettingsSnapshot next;
        await _reloadGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var isBootLoad = Volatile.Read(ref _bootLoaded) == 0;
            List<SettingEntity> rows;
            try
            {
                await using var db = await _dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
                rows = await db.Settings.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    "Runtime settings reload failed ({ExceptionType}); keeping current snapshot.",
                    ex.GetType().Name);
                return Current;
            }

            lock (_bootLock)
            {
                var effectiveBootLoad = isBootLoad && _bootLoaded == 0;
                next = ApplyDatabaseRows(rows, effectiveBootLoad);
                Volatile.Write(ref _current, next);
                if (effectiveBootLoad)
                {
                    Volatile.Write(ref _bootLoaded, 1);
                }
            }
        }
        finally
        {
            _reloadGate.Release();
        }

        NotifyChanged(Current);
        return next;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _reloadGate.Dispose();
        }
    }

    private GatewaySettingsSnapshot ApplyDatabaseRows(List<SettingEntity> rows, bool isBootLoad)
    {
        var snapshot = _baseSnapshot with
        {
            BootSessionIdleMinutes = _bootSessionIdleMinutes,
            BootMaxIdleSessionCount = _bootMaxIdleSessionCount
        };

        foreach (var row in rows)
        {
            if (SettingKeyRegistry.IsReadOnlyKey(row.Key) || !SettingKeyRegistry.TryGet(row.Key, out var descriptor))
            {
                _logger.LogWarning("Ignoring non-allowlisted runtime setting key '{Key}' in SQLite.", row.Key);
                continue;
            }

            if (!SettingKeyRegistry.TryDeserializeDbValue(descriptor, row.ValueJson, out var parsed) || parsed is null)
            {
                _logger.LogWarning(
                    "Ignoring invalid runtime setting value for '{Key}' in SQLite; falling back to env/default.",
                    descriptor.Key);
                continue;
            }

            snapshot = snapshot.WithOverride(descriptor.Key, parsed, SettingSource.Db);
        }

        if (isBootLoad)
        {
            _bootSessionIdleMinutes = snapshot.SessionIdleMinutes;
            _bootMaxIdleSessionCount = snapshot.MaxIdleSessionCount;
            snapshot = snapshot with
            {
                BootSessionIdleMinutes = _bootSessionIdleMinutes,
                BootMaxIdleSessionCount = _bootMaxIdleSessionCount
            };
        }

        return snapshot;
    }

    private void NotifyChanged(GatewaySettingsSnapshot snapshot)
    {
        var handlers = Changed;
        if (handlers is null)
        {
            return;
        }

        foreach (var handler in handlers.GetInvocationList())
        {
            try
            {
                ((Action<GatewaySettingsSnapshot>)handler)(snapshot);
            }
            catch (Exception ex)
            {
                _logger.LogDebug("Settings change listener skipped ({ExceptionType}).", ex.GetType().Name);
            }
        }
    }

    private static GatewaySettingsSnapshot BuildBaseSnapshot(IConfiguration configuration, MuaraOptions options)
    {
        var sources = new Dictionary<string, SettingSource>(SettingKeyRegistry.All.Count, StringComparer.Ordinal);
        foreach (var descriptor in SettingKeyRegistry.All)
        {
            var configPath = $"{MuaraOptions.SectionName}:{descriptor.Key.Replace('.', ':')}";
            var isConfigured = descriptor.ValueType == SettingValueTypes.StringArray
                ? IsListConfigured(configuration, configPath)
                : IsScalarConfigured(configuration, configPath);

            sources[descriptor.Key] = isConfigured ? SettingSource.Env : SettingSource.Default;
        }

        return GatewaySettingsSnapshot.FromOptions(options, sources);
    }

    private static bool IsScalarConfigured(IConfiguration configuration, string keyPath)
    {
        if (configuration is IConfigurationRoot root)
        {
            foreach (var provider in root.Providers)
            {
                if (provider.TryGet(keyPath, out var value) && value is not null)
                {
                    return true;
                }
            }

            return false;
        }

        return configuration[keyPath] is not null;
    }

    private static bool IsListConfigured(IConfiguration configuration, string keyPath)
    {
        if (configuration is IConfigurationRoot root)
        {
            foreach (var provider in root.Providers)
            {
                if (provider.GetChildKeys([], keyPath).Any())
                {
                    return true;
                }

                if (provider.TryGet(keyPath, out var exactValue) && exactValue == "")
                {
                    return true;
                }
            }

            return false;
        }

        var section = configuration.GetSection(keyPath);
        return section.GetChildren().Any() || section.Value == "";
    }
}
