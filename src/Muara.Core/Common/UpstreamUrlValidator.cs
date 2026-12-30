using System.Net;
using System.Net.Sockets;

namespace Muara.Core.Common;

public static class UpstreamUrlValidator
{
    public static Result<Uri> ValidateUrl(string? rawUrl, bool allowPrivateNetworkUpstreams)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return Result<Uri>.Failure(MuaraConstants.ErrorCodes.ValidationFailed, "Upstream URL is required.");
        }

        var trimmed = rawUrl.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return Result<Uri>.Failure(MuaraConstants.ErrorCodes.ValidationFailed, "Upstream URL must be a valid absolute URI.");
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return Result<Uri>.Failure(
                MuaraConstants.ErrorCodes.SsrfBlocked,
                "Only http and https schemes are permitted for upstream URLs.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return Result<Uri>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Upstream URL must not embed credentials in userinfo.");
        }

        if (!string.IsNullOrEmpty(uri.Fragment))
        {
            return Result<Uri>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Upstream URL must not include a URI fragment.");
        }

        var host = uri.IdnHost;
        if (string.IsNullOrWhiteSpace(host))
        {
            return Result<Uri>.Failure(MuaraConstants.ErrorCodes.ValidationFailed, "Upstream URL host is missing.");
        }

        if (IPAddress.TryParse(host.Trim('[', ']'), out var literalIp))
        {
            var ipCheck = ValidateIpAddress(literalIp, allowPrivateNetworkUpstreams);
            if (ipCheck.IsFailure)
            {
                return Result<Uri>.Failure(ipCheck.Error!);
            }

            return Result<Uri>.Success(uri);
        }

        if (!allowPrivateNetworkUpstreams && IsLocalhostName(host))
        {
            return Result<Uri>.Failure(
                MuaraConstants.ErrorCodes.SsrfBlocked,
                "Loopback and private network upstreams are disabled. Enable Muara__Security__AllowPrivateNetworkUpstreams to allow them.");
        }

        return Result<Uri>.Success(uri);
    }

    public static Result ValidateIpAddress(IPAddress address, bool allowPrivateNetworkUpstreams)
    {
        ArgumentNullException.ThrowIfNull(address);

        var normalized = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

        if (IsAlwaysBlocked(normalized))
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.SsrfBlocked,
                "Target IP address belongs to a permanently blocked link-local, metadata, or unspecified range.");
        }

        if (!allowPrivateNetworkUpstreams && IsPrivateOrLoopback(normalized))
        {
            return Result.Failure(
                MuaraConstants.ErrorCodes.SsrfBlocked,
                "Target IP address belongs to a loopback or private network range and AllowPrivateNetworkUpstreams is false.");
        }

        return Result.Success();
    }

    private static bool IsLocalhostName(string host)
    {
        var normalized = host.TrimEnd('.');
        return string.Equals(normalized, "localhost", StringComparison.OrdinalIgnoreCase) ||
               normalized.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(normalized, "host.docker.internal", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsAlwaysBlocked(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            // 0.0.0.0/8 (unspecified / "this host")
            if (b[0] == 0)
            {
                return true;
            }

            // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
            if (b[0] == 169 && b[1] == 254)
            {
                return true;
            }

            // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved/broadcast)
            if (b[0] >= 224)
            {
                return true;
            }

            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            // :: (unspecified)
            if (IPAddress.IPv6None.Equals(address) || IPAddress.IPv6Any.Equals(address))
            {
                return true;
            }

            // fe80::/10 (link-local) and ff00::/8 (multicast)
            var b = address.GetAddressBytes();
            if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
            {
                return true;
            }

            if (b[0] == 0xff)
            {
                return true;
            }

            if (TryExtractNat64Ipv4(b, out var nat64Ipv4))
            {
                return IsAlwaysBlocked(nat64Ipv4);
            }

            // 2002::/16 (6to4)
            if (b[0] == 0x20 && b[1] == 0x02)
            {
                return true;
            }

            // 2001::/32 (Teredo)
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00)
            {
                return true;
            }

            // Deprecated IPv4-compatible ::/96 (excluding ::1 loopback)
            if (IsAllZeroPrefix96(b) && !IPAddress.IsLoopback(address))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsPrivateOrLoopback(IPAddress address)
    {
        if (IPAddress.IsLoopback(address))
        {
            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            // 127.0.0.0/8
            if (b[0] == 127)
            {
                return true;
            }

            // 10.0.0.0/8 (RFC 1918)
            if (b[0] == 10)
            {
                return true;
            }

            // 172.16.0.0/12 (RFC 1918)
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            {
                return true;
            }

            // 192.168.0.0/16 (RFC 1918)
            if (b[0] == 192 && b[1] == 168)
            {
                return true;
            }

            // 100.64.0.0/10 (CGNAT / Tailscale)
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
            {
                return true;
            }

            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = address.GetAddressBytes();
            // fc00::/7 (Unique Local Addresses)
            if ((b[0] & 0xfe) == 0xfc)
            {
                return true;
            }

            if (TryExtractNat64Ipv4(b, out var nat64Ipv4))
            {
                return IsPrivateOrLoopback(nat64Ipv4);
            }

            // 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
                b[4] == 0x00 && b[5] == 0x01)
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryExtractNat64Ipv4(ReadOnlySpan<byte> b, out IPAddress ipv4)
    {
        // 64:ff9b::/96 (RFC 6052 well-known NAT64 prefix)
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
            b[4] == 0x00 && b[5] == 0x00 && b[6] == 0x00 && b[7] == 0x00 &&
            b[8] == 0x00 && b[9] == 0x00 && b[10] == 0x00 && b[11] == 0x00)
        {
            ipv4 = new IPAddress(b.Slice(12, 4));
            return true;
        }

        ipv4 = IPAddress.None;
        return false;
    }

    private static bool IsAllZeroPrefix96(ReadOnlySpan<byte> b)
    {
        for (var i = 0; i < 12; i++)
        {
            if (b[i] != 0)
            {
                return false;
            }
        }

        return true;
    }
}
