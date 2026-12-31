using System.Reflection;

namespace Muara.Core.Common;

public static class MuaraVersion
{
    public const string FallbackVersion = "0.2.2";

    public static string Current { get; } = ResolveVersion();

    private static string ResolveVersion()
    {
        var assembly = typeof(MuaraVersion).Assembly;
        var informational = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;

        if (!string.IsNullOrWhiteSpace(informational))
        {
            var plusIndex = informational.IndexOf('+');
            return plusIndex > 0 ? informational[..plusIndex] : informational;
        }

        var version = assembly.GetName().Version;
        return version is null
            ? FallbackVersion
            : $"{version.Major}.{version.Minor}.{version.Build}";
    }
}
