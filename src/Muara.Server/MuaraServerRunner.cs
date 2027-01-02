using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Server.Features.Auth;
using Muara.Server.Services;

namespace Muara.Server;

/// <summary>
/// Runs the <c>serve</c> HTTP host inside an in-process reload loop so Admin Console restarts
/// cleanly re-read boot-bound SQLite settings across Linux systemd, Docker, Windows, and macOS.
/// </summary>
public static class MuaraServerRunner
{
    public static async Task<int> RunServeLoopAsync(
        string[] args,
        Action<MuaraOptions>? configureOverride = null,
        bool enableEphemeralTestPorts = false,
        bool suppressDefaultLogging = false,
        ServerRestartCoordinator? restartCoordinator = null,
        int bindMaxRetries = ServerConstants.SystemRestartBindMaxRetries,
        TimeSpan? bindRetryDelay = null,
        Action<WebApplication, int>? onHostStarted = null,
        CancellationToken cancellationToken = default)
    {
        var coordinator = restartCoordinator ?? new ServerRestartCoordinator();
        var effectiveBindMaxRetries = Math.Max(0, bindMaxRetries);
        var effectiveBindRetryDelay = bindRetryDelay ?? TimeSpan.FromMilliseconds(ServerConstants.SystemRestartBindRetryDelayMs);

        var iteration = 0;

        while (!cancellationToken.IsCancellationRequested && !coordinator.IsProcessShuttingDown)
        {
            var isRestartIteration = iteration > 0;
            WebApplication? app = null;

            for (var bindAttempt = 0; ; bindAttempt++)
            {
                WebApplication candidate;
                try
                {
                    candidate = MuaraHostBuilder.Build(
                        args,
                        configureOverride,
                        enableEphemeralTestPorts,
                        suppressDefaultLogging,
                        coordinator);
                }
                catch (InvalidOperationException ex)
                {
                    Console.Error.WriteLine($"Configuration error: {ex.Message}");
                    return 1;
                }

                try
                {
                    await InitializeHostAsync(candidate, cancellationToken).ConfigureAwait(false);
                    coordinator.AttachLifetime(candidate.Lifetime);

                    if (cancellationToken.IsCancellationRequested || coordinator.IsProcessShuttingDown)
                    {
                        coordinator.DetachLifetime(candidate.Lifetime);
                        await SafeDisposeAsync(candidate, suppressDefaultLogging).ConfigureAwait(false);
                        return 0;
                    }

                    // UpstreamHealthProbeService owns the single initial non-blocking catalog warm-up and recurring probes.
                    await candidate.StartAsync(cancellationToken).ConfigureAwait(false);
                    app = candidate;
                    break;
                }
                catch (Exception ex) when (
                    isRestartIteration &&
                    !cancellationToken.IsCancellationRequested &&
                    !coordinator.IsProcessShuttingDown &&
                    bindAttempt < effectiveBindMaxRetries &&
                    IsTransientBindConflict(ex))
                {
                    coordinator.DetachLifetime(candidate.Lifetime);
                    await SafeDisposeAsync(candidate, suppressDefaultLogging).ConfigureAwait(false);

                    if (effectiveBindRetryDelay > TimeSpan.Zero)
                    {
                        try
                        {
                            await Task.Delay(effectiveBindRetryDelay, cancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            return 0;
                        }
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested || coordinator.IsProcessShuttingDown)
                {
                    coordinator.DetachLifetime(candidate.Lifetime);
                    await SafeDisposeAsync(candidate, suppressDefaultLogging).ConfigureAwait(false);
                    return 0;
                }
                catch (Exception ex)
                {
                    coordinator.DetachLifetime(candidate.Lifetime);
                    await SafeDisposeAsync(candidate, suppressDefaultLogging).ConfigureAwait(false);

                    if (!suppressDefaultLogging && isRestartIteration && IsTransientBindConflict(ex))
                    {
                        Console.Error.WriteLine(
                            $"Host restart failed to re-bind listener ports after {effectiveBindMaxRetries + 1} attempt(s) ({ex.GetType().Name}).");
                    }

                    throw;
                }
            }

            try
            {
                onHostStarted?.Invoke(app, iteration);
                await app.WaitForShutdownAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // External shutdown requested.
            }
            finally
            {
                coordinator.DetachLifetime(app.Lifetime);
                await SafeDisposeAsync(app, suppressDefaultLogging).ConfigureAwait(false);
            }

            if (cancellationToken.IsCancellationRequested ||
                coordinator.IsProcessShuttingDown ||
                !coordinator.ConsumeRestartRequested())
            {
                return 0;
            }

            iteration++;
        }

        return 0;
    }

    internal static bool IsTransientBindConflict(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is AddressInUseException)
            {
                return true;
            }

            if (current is SocketException socketEx &&
                socketEx.SocketErrorCode == SocketError.AddressAlreadyInUse)
            {
                return true;
            }

            if (current is AggregateException aggregate)
            {
                foreach (var inner in aggregate.InnerExceptions)
                {
                    if (IsTransientBindConflict(inner))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static async Task InitializeHostAsync(WebApplication app, CancellationToken ct)
    {
        var schemaInitializer = app.Services.GetRequiredService<IDbFirstSchemaInitializer>();
        await schemaInitializer.InitializeAsync(ct).ConfigureAwait(false);

        var settingsProvider = app.Services.GetRequiredService<GatewaySettingsProvider>();
        await settingsProvider.ReloadAsync(ct).ConfigureAwait(false);

        var dbContextFactory = app.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await OAuthClientBootstrap.EnsureDefaultClientAsync(dbContextFactory, ct).ConfigureAwait(false);
    }

    private static async ValueTask SafeDisposeAsync(WebApplication app, bool suppressDefaultLogging = false)
    {
        try
        {
            await app.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            if (!suppressDefaultLogging)
            {
                Console.Error.WriteLine($"Host dispose warning ({ex.GetType().Name}).");
            }
        }
    }
}
