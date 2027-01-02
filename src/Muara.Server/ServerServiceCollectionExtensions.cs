using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Server;
using Muara.Core.Common;
using Muara.Core.Mediator;
using Muara.Server.Features.Audit;
using Muara.Server.Features.Auth;
using Muara.Server.Features.Settings;
using Muara.Server.Security;
using Muara.Server.Services;

namespace Muara.Server;

public static class ServerServiceCollectionExtensions
{
    public static IServiceCollection AddMuaraServer(
        this IServiceCollection services,
        ServerRestartCoordinator? restartCoordinator = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddHttpContextAccessor();
        services.AddSingleton<BoundPortsState>();
        services.AddSingleton(restartCoordinator ?? new ServerRestartCoordinator());
        services.AddSingleton<GatewaySettingsProvider>();
        services.AddSingleton<IGatewaySettingsProvider>(sp => sp.GetRequiredService<GatewaySettingsProvider>());
        services.AddSingleton<AuthRateLimiter>();
        services.AddSingleton<DcrRateLimiter>();
        services.AddSingleton<McpGetRateLimiter>();
        services.AddSingleton<BoundedSseEventStreamStore>();
        services.AddSingleton<ISseEventStreamStore>(sp => sp.GetRequiredService<BoundedSseEventStreamStore>());
        services.AddSingleton<AdminEventBroadcaster>();
        services.AddSingleton<IAuditLogWriter, AuditLogWriter>();
        services.AddSingleton<LiveAuditPayloadBuffer>();
        services.AddSingleton<McpSessionRegistry>();
        services.AddHostedService<UpstreamHealthProbeService>();

        services.AddValidatorsFromAssemblyContaining<CreatePatCommandValidator>();

        services.AddTransient<IRequestHandler<CreatePatCommand, Result<CreatePatResult>>, CreatePatHandler>();
        services.AddTransient<IRequestHandler<ListPatsQuery, Result<IReadOnlyList<PatDto>>>, ListPatsHandler>();
        services.AddTransient<IRequestHandler<RevokePatCommand, Result>, RevokePatHandler>();
        services.AddTransient<IRequestHandler<DeletePatCommand, Result>, DeletePatHandler>();

        services.AddTransient<IRequestHandler<CreateOAuthClientCommand, Result<CreateOAuthClientResult>>, CreateOAuthClientHandler>();
        services.AddTransient<IRequestHandler<ListOAuthClientsQuery, Result<IReadOnlyList<OAuthClientDto>>>, ListOAuthClientsHandler>();
        services.AddTransient<IRequestHandler<UpdateOAuthClientCommand, Result<OAuthClientDto>>, UpdateOAuthClientHandler>();
        services.AddTransient<IRequestHandler<RotateOAuthClientSecretCommand, Result<RotateOAuthClientSecretResult>>, RotateOAuthClientSecretHandler>();
        services.AddTransient<IRequestHandler<RevokeOAuthClientCommand, Result>, RevokeOAuthClientHandler>();
        services.AddTransient<IRequestHandler<DeleteOAuthClientCommand, Result>, DeleteOAuthClientHandler>();

        services.AddTransient<IRequestHandler<AdminLoginCommand, Result<AdminLoginResult>>, AdminLoginHandler>();
        services.AddTransient<IRequestHandler<AdminLogoutCommand, Result>, AdminLogoutHandler>();
        services.AddTransient<IRequestHandler<GetCurrentAdminSessionQuery, Result<AdminSessionDto>>, GetCurrentAdminSessionHandler>();

        services.AddTransient<IRequestHandler<GetAuditLogsQuery, Result<IReadOnlyList<AuditLogDto>>>, GetAuditLogsHandler>();

        services.AddTransient<IRequestHandler<GetSettingsQuery, Result<SettingsResponseDto>>, GetSettingsHandler>();
        services.AddTransient<IRequestHandler<UpdateSettingsCommand, Result<SettingsResponseDto>>, UpdateSettingsHandler>();
        services.AddTransient<IRequestHandler<ResetSettingCommand, Result<SettingsResponseDto>>, ResetSettingHandler>();

        return services;
    }
}
