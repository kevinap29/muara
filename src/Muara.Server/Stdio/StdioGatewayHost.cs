using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Proxy;
using Muara.Server.Services;

namespace Muara.Server.Stdio;

internal sealed record StdioSessionProfile(string Slug);

internal sealed class StdioSessionNotifier : IDisposable
{
    private readonly IDbContextFactory<MuaraDbContext> _dbContextFactory;
    private readonly IToolCatalogAggregator _catalogAggregator;
    private readonly StdioSessionProfile _profile;
    private readonly ILogger<StdioSessionNotifier> _logger;
    private readonly CancellationTokenSource _disposeCts = new();
    private McpServer? _server;
    private int _disposed;

    public StdioSessionNotifier(
        IDbContextFactory<MuaraDbContext> dbContextFactory,
        IToolCatalogAggregator catalogAggregator,
        StdioSessionProfile profile,
        ILogger<StdioSessionNotifier> logger)
    {
        _dbContextFactory = dbContextFactory;
        _catalogAggregator = catalogAggregator;
        _profile = profile;
        _logger = logger;
        _catalogAggregator.CatalogChanged += OnCatalogChanged;
    }

    public void AttachServer(McpServer server)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (Volatile.Read(ref _disposed) == 0)
        {
            Volatile.Write(ref _server, server);
        }
    }

    private void OnCatalogChanged(object? sender, string upstreamSlug)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        var server = Volatile.Read(ref _server);
        if (server is null)
        {
            return;
        }

        CancellationToken ct;
        try
        {
            ct = _disposeCts.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var shouldNotify = await ShouldNotifyAsync(upstreamSlug, ct).ConfigureAwait(false);
                if (!shouldNotify || Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                await server
                    .SendNotificationAsync(NotificationMethods.ToolListChangedNotification, ct)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Host shutting down.
            }
            catch (Exception ex)
            {
                _logger.LogDebug("Stdio tool list notification skipped ({ExceptionType}).", ex.GetType().Name);
            }
        });
    }

    private async Task<bool> ShouldNotifyAsync(string upstreamSlug, CancellationToken ct)
    {
        await using var db = await _dbContextFactory.CreateDbContextAsync(ct).ConfigureAwait(false);
        var upstreamExists = await db.Upstreams
            .AsNoTracking()
            .AnyAsync(u => u.Slug == upstreamSlug, ct)
            .ConfigureAwait(false);

        if (!upstreamExists)
        {
            return true;
        }

        return await db.ProfileUpstreams
            .AsNoTracking()
            .AnyAsync(pu => pu.Enabled && pu.Profile.Slug == _profile.Slug && pu.Upstream.Slug == upstreamSlug, ct)
            .ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _catalogAggregator.CatalogChanged -= OnCatalogChanged;
        Volatile.Write(ref _server, null);
        // Cancel without disposing so any in-flight off-thread Task.Run never races with CTS disposal.
        _disposeCts.Cancel();
    }
}

public static class StdioGatewayHost
{
    public static async Task<int> RunAsync(
        string profileSlug,
        TextWriter? errorWriter = null,
        Action<MuaraOptions>? configureOverride = null)
    {
        errorWriter ??= Console.Error;

        if (!ServerConstants.IsSafeProfileSlug(profileSlug) || ServerConstants.IsReservedProfileSlug(profileSlug))
        {
            await errorWriter.WriteLineAsync("Invalid profile slug.").ConfigureAwait(false);
            return 1;
        }

        IHost host;
        try
        {
            var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = [] });

            // Mandatory stdout hygiene: route all logs to stderr so stdout carries pure JSON-RPC frames only.
            builder.Logging.ClearProviders();
            builder.Logging.AddConsole(opts => opts.LogToStandardErrorThreshold = LogLevel.Trace);

            builder.Services.AddMuaraCore(builder.Configuration, configureOverride);
            builder.Services.AddMuaraProxy();
            builder.Services.AddSingleton<AdminEventBroadcaster>();
            builder.Services.AddSingleton<IAuditLogWriter, AuditLogWriter>();
            builder.Services.AddSingleton(new StdioSessionProfile(profileSlug));
            builder.Services.AddSingleton<StdioSessionNotifier>();

            builder.Services
                .AddMcpServer(opts =>
                {
                    opts.ServerInfo = new Implementation
                    {
                        Name = MuaraConstants.ProductName,
                        Version = MuaraVersion.Current
                    };
                    opts.Capabilities = new ServerCapabilities
                    {
                        Tools = new ToolsCapability { ListChanged = true }
                    };
                })
                .WithStdioServerTransport()
                .ConfigureMuaraStdioHandlers(profileSlug);

            host = builder.Build();
        }
        catch (InvalidOperationException ex)
        {
            var safe = new OutputRedactor().Redact(ex.Message);
            await errorWriter.WriteLineAsync($"Configuration error: {safe}").ConfigureAwait(false);
            return 1;
        }

        StdioSessionNotifier? notifier = null;
        Task? warmTask = null;
        try
        {
            var redactor = host.Services.GetRequiredService<IOutputRedactor>();
            try
            {
                var schemaInitializer = host.Services.GetRequiredService<IDbFirstSchemaInitializer>();
                await schemaInitializer.InitializeAsync().ConfigureAwait(false);

                var dbFactory = host.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
                await using var db = await dbFactory.CreateDbContextAsync().ConfigureAwait(false);
                var profileExists = await db.Profiles
                    .AsNoTracking()
                    .AnyAsync(p => p.Slug == profileSlug)
                    .ConfigureAwait(false);

                if (!profileExists)
                {
                    await errorWriter.WriteLineAsync($"Profile '{profileSlug}' was not found.").ConfigureAwait(false);
                    return 1;
                }
            }
            catch (InvalidOperationException ex)
            {
                await errorWriter.WriteLineAsync($"Startup error: {redactor.Redact(ex.Message)}").ConfigureAwait(false);
                return 1;
            }
            catch (Exception ex)
            {
                await errorWriter.WriteLineAsync($"Startup failed ({ex.GetType().Name}).").ConfigureAwait(false);
                return 1;
            }

            notifier = host.Services.GetRequiredService<StdioSessionNotifier>();
            var aggregator = host.Services.GetRequiredService<IToolCatalogAggregator>();
            var lifetime = host.Services.GetRequiredService<IHostApplicationLifetime>();

            lifetime.ApplicationStarted.Register(() =>
            {
                var task = Task.Run(async () =>
                {
                    try
                    {
                        // Least-privilege warm-up: only discover/spawn upstreams attached to this stdio profile.
                        await aggregator.GetProfileCatalogAsync(profileSlug, lifetime.ApplicationStopping).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Best-effort initial warm-up; errors surface per-upstream via circuit breaker.
                    }
                });
                Volatile.Write(ref warmTask, task);
            });

            await host.RunAsync().ConfigureAwait(false);
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (Exception ex)
        {
            await errorWriter.WriteLineAsync($"Stdio gateway failed ({ex.GetType().Name}).").ConfigureAwait(false);
            return 1;
        }
        finally
        {
            notifier?.Dispose();

            var pendingWarm = Volatile.Read(ref warmTask);
            if (pendingWarm is not null)
            {
                try
                {
                    await pendingWarm.ConfigureAwait(false);
                }
                catch
                {
                    // Already isolated above.
                }
            }

            if (host.Services is IAsyncDisposable asyncServices)
            {
                await asyncServices.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                host.Dispose();
            }
        }
    }

    internal static IMcpServerBuilder ConfigureMuaraStdioHandlers(
        this IMcpServerBuilder builder,
        string profileSlug)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(profileSlug);

        return builder
            .WithListToolsHandler(async (request, ct) =>
            {
                var services = request.Services ?? throw new InvalidOperationException("Request services unavailable.");
                services.GetService<StdioSessionNotifier>()?.AttachServer(request.Server);
                var aggregator = services.GetRequiredService<IToolCatalogAggregator>();

                var catalogResult = await aggregator.GetProfileCatalogAsync(profileSlug, ct).ConfigureAwait(false);
                if (catalogResult.IsFailure)
                {
                    return new ListToolsResult { Tools = [] };
                }

                return new ListToolsResult { Tools = [.. catalogResult.Value!.Tools] };
            })
            .WithCallToolHandler(async (request, ct) =>
            {
                var services = request.Services ?? throw new InvalidOperationException("Request services unavailable.");
                services.GetService<StdioSessionNotifier>()?.AttachServer(request.Server);
                var aggregator = services.GetRequiredService<IToolCatalogAggregator>();
                var auditLogWriter = services.GetRequiredService<IAuditLogWriter>();
                var dbContextFactory = services.GetService<IDbContextFactory<MuaraDbContext>>();

                var toolName = request.Params?.Name ?? string.Empty;
                var args = request.Params?.Arguments is null
                    ? null
                    : (IReadOnlyDictionary<string, JsonElement>)request.Params.Arguments;

                return await McpToolAuditHelper.InvokeAndAuditAsync(
                    aggregator,
                    auditLogWriter,
                    dbContextFactory,
                    Guid.NewGuid().ToString("N"),
                    ServerConstants.ActorTypes.StdioLocal,
                    profileSlug,
                    toolName,
                    args,
                    ct).ConfigureAwait(false);
            });
    }
}
