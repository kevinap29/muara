using Microsoft.Extensions.Configuration;

namespace Muara.Core.Common;

/// <summary>
/// Binds <see cref="MuaraOptions"/> from <see cref="IConfiguration"/> with replace semantics for list
/// properties instead of .NET <c>ConfigurationBinder</c>'s default list-append behavior, preserving
/// defaults when omitted or null and treating explicit empty arrays <c>[]</c> as fail-closed empty lists.
/// </summary>
public static class MuaraOptionsBinder
{
    public static MuaraOptions Bind(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var options = new MuaraOptions();
        Bind(configuration, options);
        return options;
    }

    public static void Bind(IConfiguration configuration, MuaraOptions target)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(target);

        var section = configuration.GetSection(MuaraOptions.SectionName);

        target.Host ??= new HostOptions();
        target.Security ??= new SecurityOptions();
        target.Proxy ??= new ProxyOptions();
        target.Auth ??= new AuthOptions();

        var prevAllowedAdminHosts = target.Host.AllowedAdminHosts;
        var prevTrustedProxyNetworks = target.Host.TrustedProxyNetworks;
        var prevAllowedRedirectUriPatterns = target.Auth.AllowedRedirectUriPatterns;
        var prevAllowedOrigins = target.Auth.AllowedOrigins;
        var prevAllowedStdioCommands = target.Security.AllowedStdioCommands;
        var prevAllowedStdioWorkingDirs = target.Security.AllowedStdioWorkingDirs;

        target.Host.AllowedAdminHosts = [];
        target.Host.TrustedProxyNetworks = [];
        target.Auth.AllowedRedirectUriPatterns = [];
        target.Auth.AllowedOrigins = [];
        target.Security.AllowedStdioCommands = [];
        target.Security.AllowedStdioWorkingDirs = [];

        section.Bind(target);

        target.Host ??= new HostOptions();
        target.Security ??= new SecurityOptions();
        target.Proxy ??= new ProxyOptions();
        target.Auth ??= new AuthOptions();

        var pathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

        target.Host.AllowedAdminHosts = BindStringListOrKeep(
            configuration,
            section.GetSection(nameof(MuaraOptions.Host)).GetSection(nameof(HostOptions.AllowedAdminHosts)),
            prevAllowedAdminHosts,
            StringComparer.OrdinalIgnoreCase);

        target.Host.TrustedProxyNetworks = BindStringListOrKeep(
            configuration,
            section.GetSection(nameof(MuaraOptions.Host)).GetSection(nameof(HostOptions.TrustedProxyNetworks)),
            prevTrustedProxyNetworks,
            StringComparer.OrdinalIgnoreCase);

        target.Auth.AllowedRedirectUriPatterns = BindStringListOrKeep(
            configuration,
            section.GetSection(nameof(MuaraOptions.Auth)).GetSection(nameof(AuthOptions.AllowedRedirectUriPatterns)),
            prevAllowedRedirectUriPatterns,
            StringComparer.Ordinal);

        target.Auth.AllowedOrigins = BindStringListOrKeep(
            configuration,
            section.GetSection(nameof(MuaraOptions.Auth)).GetSection(nameof(AuthOptions.AllowedOrigins)),
            prevAllowedOrigins,
            StringComparer.OrdinalIgnoreCase);

        target.Security.AllowedStdioCommands = BindStringListOrKeep(
            configuration,
            section.GetSection(nameof(MuaraOptions.Security)).GetSection(nameof(SecurityOptions.AllowedStdioCommands)),
            prevAllowedStdioCommands,
            pathComparer);

        target.Security.AllowedStdioWorkingDirs = BindStringListOrKeep(
            configuration,
            section.GetSection(nameof(MuaraOptions.Security)).GetSection(nameof(SecurityOptions.AllowedStdioWorkingDirs)),
            prevAllowedStdioWorkingDirs,
            pathComparer);
    }

    private static List<string> BindStringListOrKeep(
        IConfiguration rootConfiguration,
        IConfigurationSection listSection,
        List<string>? previous,
        StringComparer comparer)
    {
        if (rootConfiguration is IConfigurationRoot configRoot)
        {
            var providers = configRoot.Providers.ToList();
            for (var i = providers.Count - 1; i >= 0; i--)
            {
                var provider = providers[i];
                var childKeys = provider
                    .GetChildKeys([], listSection.Path)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (childKeys.Count > 0)
                {
                    childKeys.Sort(CompareConfigKeys);
                    var values = new List<string>(childKeys.Count);
                    foreach (var childKey in childKeys)
                    {
                        var fullKey = ConfigurationPath.Combine(listSection.Path, childKey);
                        if (provider.TryGet(fullKey, out var value) && value is not null)
                        {
                            values.Add(value);
                        }
                    }

                    return NormalizeDistinctStrings(values, comparer);
                }

                if (provider.TryGet(listSection.Path, out var exactValue) && exactValue is "")
                {
                    return [];
                }
            }

            return previous is null ? [] : NormalizeDistinctStrings(previous, comparer);
        }

        var children = listSection.GetChildren().ToList();
        if (children.Count > 0)
        {
            return NormalizeDistinctStrings(children.Select(c => c.Value ?? string.Empty), comparer);
        }

        if (listSection.Value is "")
        {
            return [];
        }

        return previous is null ? [] : NormalizeDistinctStrings(previous, comparer);
    }

    private static List<string> NormalizeDistinctStrings(IEnumerable<string> values, StringComparer comparer)
    {
        var seen = new HashSet<string>(comparer);
        var result = new List<string>();
        foreach (var raw in values)
        {
            var trimmed = raw.Trim();
            if (!string.IsNullOrEmpty(trimmed) && seen.Add(trimmed))
            {
                result.Add(trimmed);
            }
        }

        return result;
    }

    private static int CompareConfigKeys(string x, string y)
    {
        var xIsInt = int.TryParse(x, out var xi);
        var yIsInt = int.TryParse(y, out var yi);
        if (xIsInt && yIsInt)
        {
            return xi.CompareTo(yi);
        }

        return StringComparer.OrdinalIgnoreCase.Compare(x, y);
    }
}
