using Microsoft.Extensions.DependencyInjection;
using Muara.Core.Contracts;

namespace Muara.Proxy;

public static class ProxyServiceCollectionExtensions
{
    public static IServiceCollection AddMuaraProxy(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddSingleton<IUpstreamCircuitBreaker, UpstreamCircuitBreaker>();
        services.AddSingleton<UpstreamSessionPool>();
        services.AddSingleton<StreamableHttpUpstreamClient>();
        services.AddSingleton<StdioUpstreamClient>();
        services.AddSingleton<IUpstreamProxyClient, CompositeUpstreamProxyClient>();
        services.AddSingleton<IToolCatalogAggregator, ToolCatalogAggregator>();

        return services;
    }
}
