using FluentValidation;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Features.Profiles;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Core.Security;

namespace Muara.Core;

public static class CoreServiceCollectionExtensions
{
    public static IServiceCollection AddMuaraCore(
        this IServiceCollection services,
        IConfiguration configuration,
        Action<MuaraOptions>? configureOverride = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        services.AddOptions<MuaraOptions>()
            .Configure(opts =>
            {
                MuaraOptionsBinder.Bind(configuration, opts);
                configureOverride?.Invoke(opts);
            });

        services.AddSingleton<SqlitePragmaConnectionInterceptor>();

        services.AddDbContextFactory<MuaraDbContext>((sp, dbOptions) =>
        {
            var opts = sp.GetRequiredService<IOptions<MuaraOptions>>().Value;
            var dataDir = MuaraOptions.ResolveDataDirectory(opts.DataDirectory);
            Directory.CreateDirectory(dataDir);
            var dbPath = Path.Combine(dataDir, MuaraConstants.DefaultDatabaseFileName);
            var connBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = dbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Cache = SqliteCacheMode.Default
            };

            dbOptions.UseSqlite(connBuilder.ConnectionString)
                .AddInterceptors(sp.GetRequiredService<SqlitePragmaConnectionInterceptor>());
        });

        services.AddSingleton<IDbFirstSchemaInitializer, DbFirstSchemaInitializer>();
        services.AddSingleton<IOutputRedactor, OutputRedactor>();
        services.AddSingleton<ISecretVault, AesGcmSecretVault>();

        services.AddScoped<IMediator, MuaraMediator>();
        services.AddTransient(typeof(IPipelineBehavior<,>), typeof(ValidationBehavior<,>));
        services.AddValidatorsFromAssemblyContaining<UpsertUpstreamCommandValidator>();

        services.AddTransient<IRequestHandler<UpsertUpstreamCommand, Result<UpstreamDto>>, UpsertUpstreamHandler>();
        services.AddTransient<IRequestHandler<GetUpstreamsQuery, Result<IReadOnlyList<UpstreamDto>>>, GetUpstreamsHandler>();
        services.AddTransient<IRequestHandler<ToggleUpstreamCommand, Result<UpstreamDto>>, ToggleUpstreamHandler>();
        services.AddTransient<IRequestHandler<DeleteUpstreamCommand, Result>, DeleteUpstreamHandler>();

        services.AddTransient<IRequestHandler<UpsertProfileCommand, Result<ProfileDto>>, UpsertProfileHandler>();
        services.AddTransient<IRequestHandler<GetProfilesQuery, Result<IReadOnlyList<ProfileDto>>>, GetProfilesHandler>();
        services.AddTransient<IRequestHandler<DeleteProfileCommand, Result>, DeleteProfileHandler>();

        return services;
    }
}
