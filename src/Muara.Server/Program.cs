using Microsoft.Extensions.DependencyInjection;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Features.Auth;

// Execute standalone CLI subcommands BEFORE creating the host, SQLite DB, or master key.
var cliExitCode = CliCommands.TryExecute(args);
if (cliExitCode.HasValue)
{
    return cliExitCode.Value;
}

Microsoft.AspNetCore.Builder.WebApplication app;
try
{
    app = MuaraHostBuilder.Build(args);
}
catch (InvalidOperationException ex)
{
    Console.Error.WriteLine($"Configuration error: {ex.Message}");
    return 1;
}

await using (app)
{
    var schemaInitializer = app.Services.GetRequiredService<IDbFirstSchemaInitializer>();
    await schemaInitializer.InitializeAsync().ConfigureAwait(false);

    var dbContextFactory = app.Services.GetRequiredService<Microsoft.EntityFrameworkCore.IDbContextFactory<MuaraDbContext>>();
    await OAuthClientBootstrap.EnsureDefaultClientAsync(dbContextFactory).ConfigureAwait(false);

    // Warm catalog non-blocking once server starts; UpstreamHealthProbeService handles recurring probes.
    var catalogAggregator = app.Services.GetRequiredService<IToolCatalogAggregator>();
    app.Lifetime.ApplicationStarted.Register(() =>
    {
        _ = Task.Run(async () =>
        {
            try
            {
                await catalogAggregator.RefreshAllAsync(app.Lifetime.ApplicationStopping).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort initial warm-up; errors are surfaced per-upstream via circuit breaker.
            }
        });
    });

    await app.RunAsync().ConfigureAwait(false);
}

return 0;
