using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.DependencyInjection;
using Muara.Core.Common;
using HostOptions = Muara.Core.Common.HostOptions;

namespace Muara.Server.Security;

/// <summary>
/// Resolves client IPs safely across direct loopback, Reverse Proxy (<c>ForwardedHeaders</c>),
/// and optional Cloudflare Tunnel (<c>CF-Connecting-IP</c>) without trusting spoofed headers.
/// </summary>
public static class ClientIpResolver
{
    public static IPAddress? Normalize(IPAddress? address)
    {
        if (address is null)
        {
            return null;
        }

        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    public static bool IsLoopback(IPAddress? address)
    {
        var normalized = Normalize(address);
        return normalized is not null && IPAddress.IsLoopback(normalized);
    }

    /// <summary>
    /// Captures direct TCP peer metadata BEFORE <c>UseForwardedHeaders</c> mutates <c>RemoteIpAddress</c>.
    /// </summary>
    public static void CaptureDirectPeer(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var normalized = Normalize(context.Connection.RemoteIpAddress);
        context.Items[ServerConstants.DirectPeerRemoteIpItemKey] = normalized;
        context.Items[ServerConstants.DirectPeerIsLoopbackItemKey] = normalized is not null && IPAddress.IsLoopback(normalized);
    }

    /// <summary>
    /// Configures ASP.NET Core right-to-left <see cref="ForwardedHeadersOptions"/> restricted to loopback proxies
    /// with a strict <c>ForwardLimit = 2</c>. Uses .NET 10 <c>KnownIPNetworks</c> (non-obsolete).
    /// </summary>
    public static void ConfigureForwardedHeaders(
        ForwardedHeadersOptions options,
        IReadOnlyList<string>? trustedProxyNetworks = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
        options.ForwardLimit = 2;
        options.KnownProxies.Clear();
        options.KnownProxies.Add(IPAddress.Loopback);
        options.KnownProxies.Add(IPAddress.IPv6Loopback);
        options.KnownIPNetworks.Clear();
        options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse("127.0.0.0/8"));
        options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse("::1/128"));

        if (trustedProxyNetworks is { Count: > 0 })
        {
            foreach (var raw in trustedProxyNetworks)
            {
                if (!string.IsNullOrWhiteSpace(raw) &&
                    System.Net.IPNetwork.TryParse(raw.Trim(), out var network))
                {
                    options.KnownIPNetworks.Add(network);
                }
            }
        }
    }

    public static bool IsDirectPeerLoopback(HttpContext context)
    {
        if (context.Items.TryGetValue(ServerConstants.DirectPeerIsLoopbackItemKey, out var flag) &&
            flag is bool isLoopback)
        {
            return isLoopback;
        }

        return IsLoopback(context.Connection.RemoteIpAddress);
    }

    public static IPAddress? ResolveClientIp(HttpContext context, HostOptions hostOptions)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(hostOptions);

        var directPeerIp = context.Items.TryGetValue(ServerConstants.DirectPeerRemoteIpItemKey, out var captured)
            ? captured as IPAddress
            : Normalize(context.Connection.RemoteIpAddress);

        var directPeerIsLoopback = IsDirectPeerLoopback(context);

        if (!hostOptions.TrustProxyHeaders)
        {
            return directPeerIp;
        }

        if (hostOptions.TrustCloudflareHeaders && directPeerIsLoopback)
        {
            var boundPorts = context.RequestServices?.GetService<BoundPortsState>();
            var isPublicListener = boundPorts is null ||
                                   boundPorts.PublicPort <= 0 ||
                                   context.Connection.LocalPort == boundPorts.PublicPort;

            if (isPublicListener)
            {
                var cfValues = context.Request.Headers[ServerConstants.CfConnectingIpHeaderName];
                if (cfValues.Count == 1)
                {
                    var raw = cfValues[0]?.Trim();
                    if (!string.IsNullOrEmpty(raw) &&
                        !raw.Contains(',', StringComparison.Ordinal) &&
                        !raw.Contains('%', StringComparison.Ordinal) &&
                        IPAddress.TryParse(raw, out var cfIp) &&
                        !(cfIp.AddressFamily == AddressFamily.InterNetworkV6 && cfIp.ScopeId != 0))
                    {
                        return Normalize(cfIp);
                    }
                }
            }
        }

        return Normalize(context.Connection.RemoteIpAddress) ?? directPeerIp;
    }

    public static string ResolveClientIpKey(HttpContext context, HostOptions hostOptions)
    {
        var ip = ResolveClientIp(context, hostOptions);
        if (ip is null)
        {
            return "unknown";
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !IPAddress.IsLoopback(ip))
        {
            Span<byte> bytes = stackalloc byte[16];
            if (ip.TryWriteBytes(bytes, out var written) && written == 16)
            {
                bytes[8..].Clear();
                return $"{new IPAddress(bytes)}/64";
            }
        }

        return ip.ToString();
    }
}
