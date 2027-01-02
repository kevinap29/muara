using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Muara.Core;
using Muara.Core.Common;
using Muara.Proxy;
using Muara.Server.Cli;
using Muara.Server.Endpoints;
using Muara.Server.Security;
using Muara.Server.Services;

namespace Muara.Server;

public static class MuaraHostBuilder
{
    public static WebApplication Build(
        string[] args,
        Action<MuaraOptions>? configureOverride = null,
        bool enableEphemeralTestPorts = false,
        bool suppressDefaultLogging = false,
        ServerRestartCoordinator? restartCoordinator = null)
    {
        var builder = WebApplication.CreateBuilder(args);

        if (suppressDefaultLogging)
        {
            builder.Logging.ClearProviders();
        }
        else if (string.IsNullOrWhiteSpace(builder.Configuration["Logging:LogLevel:Microsoft.EntityFrameworkCore.Database.Command"]))
        {
            builder.Logging.AddFilter("Microsoft.EntityFrameworkCore.Database.Command", LogLevel.Warning);
        }

        var startupOptions = MuaraOptionsBinder.Bind(builder.Configuration);
        configureOverride?.Invoke(startupOptions);

        var validationErrors = ValidateStartupOptions(startupOptions, enableEphemeralTestPorts);
        if (validationErrors.Count > 0)
        {
            throw new InvalidOperationException(string.Join(" ", validationErrors));
        }

        var publicIp = IPAddress.Parse(startupOptions.Host.PublicBindAddress);
        var adminIp = IPAddress.Parse(startupOptions.Host.AdminBindAddress);

        builder.WebHost.ConfigureKestrel(serverOptions =>
        {
            serverOptions.AddServerHeader = false;
            serverOptions.Limits.MaxRequestBodySize = ServerConstants.MaxRequestBodyBytes;
            serverOptions.Listen(publicIp, startupOptions.Host.PublicPort);
            serverOptions.Listen(adminIp, startupOptions.Host.AdminPort);
        });

        builder.Services.Configure<Microsoft.Extensions.Hosting.HostOptions>(opts =>
            opts.ShutdownTimeout = TimeSpan.FromSeconds(ServerConstants.HostShutdownTimeoutSeconds));
        builder.Services.Configure<ForwardedHeadersOptions>(opts =>
            ClientIpResolver.ConfigureForwardedHeaders(opts, startupOptions.Host.TrustedProxyNetworks));
        builder.Services.AddMuaraCore(builder.Configuration, configureOverride);
        builder.Services.AddMuaraProxy();
        builder.Services.AddMuaraServer(restartCoordinator);

        builder.Services
            .AddMcpServer(opts =>
            {
                opts.ServerInfo = new Implementation
                {
                    Name = MuaraConstants.ProductName,
                    Version = MuaraVersion.Current
                };
            })
            .WithHttpTransport(opts =>
            {
                opts.Stateless = false;
                opts.PerSessionExecutionContext = false;
            })
            .WithListToolsHandler(PublicMcpEndpoints.HandleListToolsAsync)
            .WithCallToolHandler(PublicMcpEndpoints.HandleCallToolAsync);

        builder.Services.AddOptions<HttpServerTransportOptions>()
            .Configure<IGatewaySettingsProvider, ISseEventStreamStore>((opts, settingsProvider, eventStreamStore) =>
            {
                if (settingsProvider is GatewaySettingsProvider concrete)
                {
                    concrete.EnsureBootLoaded();
                }

                var snap = settingsProvider.Current;
                opts.IdleTimeout = TimeSpan.FromMinutes(snap.BootSessionIdleMinutes);
                opts.MaxIdleSessionCount = snap.BootMaxIdleSessionCount;
                opts.EventStreamStore = eventStreamStore;
            });

        var app = builder.Build();

        // Seed initial port state; ApplicationStarted refreshes exact bound ephemeral ports when port=0 is used.
        var boundPorts = app.Services.GetRequiredService<BoundPortsState>();
        boundPorts.PublicPort = startupOptions.Host.PublicPort;
        boundPorts.AdminPort = startupOptions.Host.AdminPort;
        app.Lifetime.ApplicationStarted.Register(() => UpdateBoundPorts(app, publicIp, startupOptions.Host.PublicPort, adminIp, startupOptions.Host.AdminPort));
        app.Lifetime.ApplicationStopping.Register(() => app.Services.GetRequiredService<AdminEventBroadcaster>().Dispose());

        // Exact middleware order: capture direct TCP peer -> optional ForwardedHeaders -> dual-port isolation -> auth -> endpoints.
        app.Use(async (context, next) =>
        {
            ClientIpResolver.CaptureDirectPeer(context);
            await next(context).ConfigureAwait(false);
        });

        if (startupOptions.Host.TrustProxyHeaders)
        {
            app.UseForwardedHeaders();
        }

        app.UseMiddleware<DualPortIsolationMiddleware>();
        app.UseMiddleware<AdminSessionAuthMiddleware>();
        app.UsePublicMcpAuth();

        app.MapHealthEndpoints();
        app.MapOAuthEndpoints();
        app.MapPublicMcpEndpoints();
        app.MapAdminEndpoints();

        return app;
    }

    public static IReadOnlyList<string> ValidateStartupOptions(
        MuaraOptions options,
        bool enableEphemeralTestPorts = false)
    {
        ArgumentNullException.ThrowIfNull(options);
        var errors = new List<string>();

        var minPort = enableEphemeralTestPorts ? 0 : 1;
        if (options.Host.PublicPort < minPort || options.Host.PublicPort > 65535)
        {
            errors.Add($"Host:PublicPort must be between {minPort} and 65535.");
        }

        if (options.Host.AdminPort < minPort || options.Host.AdminPort > 65535)
        {
            errors.Add($"Host:AdminPort must be between {minPort} and 65535.");
        }

        var bothEphemeral = enableEphemeralTestPorts && options.Host.PublicPort == 0 && options.Host.AdminPort == 0;
        if (!bothEphemeral && options.Host.PublicPort == options.Host.AdminPort)
        {
            errors.Add("Host:PublicPort and Host:AdminPort must not be equal.");
        }

        if (!IPAddress.TryParse(options.Host.PublicBindAddress, out _))
        {
            errors.Add("Host:PublicBindAddress must be a valid IP address.");
        }

        if (!IPAddress.TryParse(options.Host.AdminBindAddress, out _))
        {
            errors.Add("Host:AdminBindAddress must be a valid IP address.");
        }

        if (options.Host.TrustedProxyNetworks is { Count: > 0 } trustedNetworks)
        {
            foreach (var rawNetwork in trustedNetworks)
            {
                if (string.IsNullOrWhiteSpace(rawNetwork) ||
                    !System.Net.IPNetwork.TryParse(rawNetwork.Trim(), out _))
                {
                    errors.Add("Host:TrustedProxyNetworks must contain valid CIDR network entries.");
                    break;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(options.Host.PublicBaseUrl))
        {
            if (!Uri.TryCreate(options.Host.PublicBaseUrl.Trim(), UriKind.Absolute, out var baseUri) ||
                (!string.Equals(baseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) ||
                !string.IsNullOrEmpty(baseUri.UserInfo) ||
                !string.IsNullOrEmpty(baseUri.Query) ||
                !string.IsNullOrEmpty(baseUri.Fragment))
            {
                errors.Add("Host:PublicBaseUrl must be an absolute http/https URL without userinfo, query, or fragment.");
            }
        }

        if (options.Auth.AdminSessionTtlHours < 1)
        {
            errors.Add("Auth:AdminSessionTtlHours must be at least 1.");
        }

        if (options.Auth.MaxDynamicOAuthClients < 0)
        {
            errors.Add("Auth:MaxDynamicOAuthClients must be at least 0.");
        }

        if (options.Auth.DynamicClientTtlDays < 1)
        {
            errors.Add("Auth:DynamicClientTtlDays must be at least 1.");
        }

        if (options.Auth.DcrRateLimitPerMinute < 1)
        {
            errors.Add("Auth:DcrRateLimitPerMinute must be at least 1.");
        }

        if (options.Proxy.HealthProbeIntervalSeconds < ServerConstants.MinHealthProbeIntervalSeconds)
        {
            errors.Add($"Proxy:HealthProbeIntervalSeconds must be at least {ServerConstants.MinHealthProbeIntervalSeconds}.");
        }

        if (options.Proxy.SessionIdleMinutes is < 5 or > 1440)
        {
            errors.Add("Proxy:SessionIdleMinutes must be between 5 and 1440.");
        }

        if (options.Proxy.MaxIdleSessionCount is < 10 or > 10000)
        {
            errors.Add("Proxy:MaxIdleSessionCount must be between 10 and 10000.");
        }

        if (!PassphraseHasher.IsValidHashFormat(options.Security.OwnerPassphraseHash))
        {
            errors.Add(
                "Security:OwnerPassphraseHash is missing or invalid. Run 'muara hash-passphrase' and set Muara__Security__OwnerPassphraseHash.");
        }

        return errors;
    }

    internal static void UpdateBoundPorts(
        WebApplication app,
        IPAddress configuredPublicIp,
        int configuredPublicPort,
        IPAddress configuredAdminIp,
        int configuredAdminPort)
    {
        var addresses = app.Services
            .GetRequiredService<IServer>()
            .Features
            .Get<IServerAddressesFeature>()
            ?.Addresses
            .ToList();

        if (addresses is null || addresses.Count < 2)
        {
            return;
        }

        var parsed = new List<(IPAddress? Ip, int Port)>(addresses.Count);
        foreach (var raw in addresses)
        {
            if (Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            {
                IPAddress? ip = null;
                if (IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var parsedIp))
                {
                    ip = ClientIpResolver.Normalize(parsedIp);
                }

                parsed.Add((ip, uri.Port));
            }
        }

        if (parsed.Count < 2)
        {
            return;
        }

        var normPublicIp = ClientIpResolver.Normalize(configuredPublicIp);
        var normAdminIp = ClientIpResolver.Normalize(configuredAdminIp);
        var boundPorts = app.Services.GetRequiredService<BoundPortsState>();

        if (configuredPublicPort > 0 && configuredAdminPort > 0 && configuredPublicPort != configuredAdminPort)
        {
            var pubMatch = parsed.FirstOrDefault(p => p.Port == configuredPublicPort && (p.Ip is null || Equals(p.Ip, normPublicIp)));
            var admMatch = parsed.FirstOrDefault(p => p.Port == configuredAdminPort && (p.Ip is null || Equals(p.Ip, normAdminIp)));
            if (pubMatch.Port > 0 && admMatch.Port > 0)
            {
                boundPorts.PublicPort = pubMatch.Port;
                boundPorts.AdminPort = admMatch.Port;
                return;
            }
        }

        if (!Equals(normPublicIp, normAdminIp))
        {
            var pubMatch = parsed.FirstOrDefault(p => Equals(p.Ip, normPublicIp));
            var admMatch = parsed.FirstOrDefault(p => Equals(p.Ip, normAdminIp));
            if (pubMatch.Port > 0 && admMatch.Port > 0)
            {
                boundPorts.PublicPort = pubMatch.Port;
                boundPorts.AdminPort = admMatch.Port;
                return;
            }
        }

        // Ephemeral port=0 listeners on identical bind IPs preserve Kestrel Listen() order.
        if (parsed[0].Port > 0 && parsed[1].Port > 0 && parsed[0].Port != parsed[1].Port)
        {
            boundPorts.PublicPort = parsed[0].Port;
            boundPorts.AdminPort = parsed[1].Port;
        }
    }
}
