using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Muara.Core.Common;

public enum SettingSource
{
    Default,
    Env,
    Db
}

public static class SettingValueTypes
{
    public const string Int = "int";
    public const string Bool = "bool";
    public const string StringArray = "string_array";
}

public static class SettingTiers
{
    public const string Live = "live";
    public const string Sensitive = "sensitive";
    public const string Restart = "restart";
}

public sealed record SettingDescriptor(
    string Key,
    string Category,
    string Tier,
    string ValueType,
    int? Min,
    int? Max,
    bool RequiresRestart,
    bool Sensitive,
    string Description);

public sealed record GatewaySettingsSnapshot(
    int HealthProbeIntervalSeconds,
    int CircuitBreakerFailureThreshold,
    int CircuitBreakerCooldownSeconds,
    int StdioShutdownTimeoutSeconds,
    int AccessTokenTtlMinutes,
    int RefreshTokenTtlDays,
    int AdminSessionTtlHours,
    bool EnableDynamicClientRegistration,
    IReadOnlyList<string> AllowedRedirectUriPatterns,
    int MaxDynamicOAuthClients,
    int DynamicClientTtlDays,
    int DcrRateLimitPerMinute,
    int SessionIdleMinutes,
    int MaxIdleSessionCount,
    int BootSessionIdleMinutes,
    int BootMaxIdleSessionCount,
    IReadOnlyDictionary<string, SettingSource> Sources)
{
    public bool HasPendingRestart =>
        SessionIdleMinutes != BootSessionIdleMinutes ||
        MaxIdleSessionCount != BootMaxIdleSessionCount;

    public static GatewaySettingsSnapshot FromOptions(
        MuaraOptions options,
        IReadOnlyDictionary<string, SettingSource>? sources = null,
        int? bootSessionIdleMinutes = null,
        int? bootMaxIdleSessionCount = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        var sessionIdleMinutes = Math.Max(1, options.Proxy.SessionIdleMinutes);
        var maxIdleSessionCount = Math.Max(1, options.Proxy.MaxIdleSessionCount);
        var sourceMap = sources is null
            ? SettingKeyRegistry.CreateDefaultSources(SettingSource.Default)
            : new Dictionary<string, SettingSource>(sources, StringComparer.Ordinal);

        return new GatewaySettingsSnapshot(
            HealthProbeIntervalSeconds: Math.Max(1, options.Proxy.HealthProbeIntervalSeconds),
            CircuitBreakerFailureThreshold: Math.Max(1, options.Proxy.CircuitBreakerFailureThreshold),
            CircuitBreakerCooldownSeconds: Math.Max(1, options.Proxy.CircuitBreakerCooldownSeconds),
            StdioShutdownTimeoutSeconds: Math.Clamp(options.Proxy.StdioShutdownTimeoutSeconds, 1, 10),
            AccessTokenTtlMinutes: Math.Max(1, options.Auth.AccessTokenTtlMinutes),
            RefreshTokenTtlDays: Math.Max(1, options.Auth.RefreshTokenTtlDays),
            AdminSessionTtlHours: Math.Max(1, options.Auth.AdminSessionTtlHours),
            EnableDynamicClientRegistration: options.Auth.EnableDynamicClientRegistration,
            AllowedRedirectUriPatterns: [.. options.Auth.AllowedRedirectUriPatterns],
            MaxDynamicOAuthClients: Math.Max(0, options.Auth.MaxDynamicOAuthClients),
            DynamicClientTtlDays: Math.Max(1, options.Auth.DynamicClientTtlDays),
            DcrRateLimitPerMinute: Math.Max(1, options.Auth.DcrRateLimitPerMinute),
            SessionIdleMinutes: sessionIdleMinutes,
            MaxIdleSessionCount: maxIdleSessionCount,
            BootSessionIdleMinutes: bootSessionIdleMinutes ?? sessionIdleMinutes,
            BootMaxIdleSessionCount: bootMaxIdleSessionCount ?? maxIdleSessionCount,
            Sources: sourceMap);
    }

    public object GetValue(string key) => key switch
    {
        SettingKeyRegistry.ProxyHealthProbeIntervalSeconds => HealthProbeIntervalSeconds,
        SettingKeyRegistry.ProxyCircuitBreakerFailureThreshold => CircuitBreakerFailureThreshold,
        SettingKeyRegistry.ProxyCircuitBreakerCooldownSeconds => CircuitBreakerCooldownSeconds,
        SettingKeyRegistry.ProxyStdioShutdownTimeoutSeconds => StdioShutdownTimeoutSeconds,
        SettingKeyRegistry.AuthAccessTokenTtlMinutes => AccessTokenTtlMinutes,
        SettingKeyRegistry.AuthRefreshTokenTtlDays => RefreshTokenTtlDays,
        SettingKeyRegistry.AuthAdminSessionTtlHours => AdminSessionTtlHours,
        SettingKeyRegistry.AuthEnableDynamicClientRegistration => EnableDynamicClientRegistration,
        SettingKeyRegistry.AuthAllowedRedirectUriPatterns => AllowedRedirectUriPatterns,
        SettingKeyRegistry.AuthMaxDynamicOAuthClients => MaxDynamicOAuthClients,
        SettingKeyRegistry.AuthDynamicClientTtlDays => DynamicClientTtlDays,
        SettingKeyRegistry.AuthDcrRateLimitPerMinute => DcrRateLimitPerMinute,
        SettingKeyRegistry.ProxySessionIdleMinutes => SessionIdleMinutes,
        SettingKeyRegistry.ProxyMaxIdleSessionCount => MaxIdleSessionCount,
        _ => throw new ArgumentOutOfRangeException(nameof(key), key, "Unknown setting key.")
    };

    public SettingSource GetSource(string key) =>
        Sources.TryGetValue(key, out var source) ? source : SettingSource.Default;

    public bool IsPendingRestart(string key) => key switch
    {
        SettingKeyRegistry.ProxySessionIdleMinutes => SessionIdleMinutes != BootSessionIdleMinutes,
        SettingKeyRegistry.ProxyMaxIdleSessionCount => MaxIdleSessionCount != BootMaxIdleSessionCount,
        _ => false
    };

    public GatewaySettingsSnapshot WithOverride(string key, object value, SettingSource source)
    {
        var updatedSources = new Dictionary<string, SettingSource>(Sources, StringComparer.Ordinal)
        {
            [key] = source
        };

        return key switch
        {
            SettingKeyRegistry.ProxyHealthProbeIntervalSeconds => this with
            {
                HealthProbeIntervalSeconds = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.ProxyCircuitBreakerFailureThreshold => this with
            {
                CircuitBreakerFailureThreshold = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.ProxyCircuitBreakerCooldownSeconds => this with
            {
                CircuitBreakerCooldownSeconds = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.ProxyStdioShutdownTimeoutSeconds => this with
            {
                StdioShutdownTimeoutSeconds = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.AuthAccessTokenTtlMinutes => this with
            {
                AccessTokenTtlMinutes = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.AuthRefreshTokenTtlDays => this with
            {
                RefreshTokenTtlDays = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.AuthAdminSessionTtlHours => this with
            {
                AdminSessionTtlHours = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.AuthEnableDynamicClientRegistration => this with
            {
                EnableDynamicClientRegistration = (bool)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.AuthAllowedRedirectUriPatterns => this with
            {
                AllowedRedirectUriPatterns = [.. (IReadOnlyList<string>)value],
                Sources = updatedSources
            },
            SettingKeyRegistry.AuthMaxDynamicOAuthClients => this with
            {
                MaxDynamicOAuthClients = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.AuthDynamicClientTtlDays => this with
            {
                DynamicClientTtlDays = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.AuthDcrRateLimitPerMinute => this with
            {
                DcrRateLimitPerMinute = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.ProxySessionIdleMinutes => this with
            {
                SessionIdleMinutes = (int)value,
                Sources = updatedSources
            },
            SettingKeyRegistry.ProxyMaxIdleSessionCount => this with
            {
                MaxIdleSessionCount = (int)value,
                Sources = updatedSources
            },
            _ => throw new ArgumentOutOfRangeException(nameof(key), key, "Unknown setting key.")
        };
    }
}

public interface IGatewaySettingsProvider
{
    GatewaySettingsSnapshot Current { get; }
    event Action<GatewaySettingsSnapshot>? Changed;
    void ApplySnapshot(GatewaySettingsSnapshot snapshot);
}

public static class SettingKeyRegistry
{
    public const string ProxyHealthProbeIntervalSeconds = "Proxy.HealthProbeIntervalSeconds";
    public const string ProxyCircuitBreakerFailureThreshold = "Proxy.CircuitBreakerFailureThreshold";
    public const string ProxyCircuitBreakerCooldownSeconds = "Proxy.CircuitBreakerCooldownSeconds";
    public const string ProxyStdioShutdownTimeoutSeconds = "Proxy.StdioShutdownTimeoutSeconds";
    public const string AuthAccessTokenTtlMinutes = "Auth.AccessTokenTtlMinutes";
    public const string AuthRefreshTokenTtlDays = "Auth.RefreshTokenTtlDays";
    public const string AuthAdminSessionTtlHours = "Auth.AdminSessionTtlHours";

    public const string AuthEnableDynamicClientRegistration = "Auth.EnableDynamicClientRegistration";
    public const string AuthAllowedRedirectUriPatterns = "Auth.AllowedRedirectUriPatterns";
    public const string AuthMaxDynamicOAuthClients = "Auth.MaxDynamicOAuthClients";
    public const string AuthDynamicClientTtlDays = "Auth.DynamicClientTtlDays";
    public const string AuthDcrRateLimitPerMinute = "Auth.DcrRateLimitPerMinute";

    public const string ProxySessionIdleMinutes = "Proxy.SessionIdleMinutes";
    public const string ProxyMaxIdleSessionCount = "Proxy.MaxIdleSessionCount";

    public static IReadOnlyList<SettingDescriptor> All { get; } =
    [
        // Safe live-apply (7)
        new(
            ProxyHealthProbeIntervalSeconds,
            "proxy",
            SettingTiers.Live,
            SettingValueTypes.Int,
            Min: 5,
            Max: 3600,
            RequiresRestart: false,
            Sensitive: false,
            "Interval between upstream health checks (seconds)."),
        new(
            ProxyCircuitBreakerFailureThreshold,
            "proxy",
            SettingTiers.Live,
            SettingValueTypes.Int,
            Min: 1,
            Max: 20,
            RequiresRestart: false,
            Sensitive: false,
            "Consecutive failures before marking an upstream offline."),
        new(
            ProxyCircuitBreakerCooldownSeconds,
            "proxy",
            SettingTiers.Live,
            SettingValueTypes.Int,
            Min: 1,
            Max: 600,
            RequiresRestart: false,
            Sensitive: false,
            "Cooldown before retrying an offline upstream (seconds)."),
        new(
            ProxyStdioShutdownTimeoutSeconds,
            "proxy",
            SettingTiers.Live,
            SettingValueTypes.Int,
            Min: 1,
            Max: 10,
            RequiresRestart: false,
            Sensitive: false,
            "Graceful shutdown wait timeout for stdio child processes (seconds)."),
        new(
            AuthAccessTokenTtlMinutes,
            "auth",
            SettingTiers.Live,
            SettingValueTypes.Int,
            Min: 5,
            Max: 1440,
            RequiresRestart: false,
            Sensitive: false,
            "Lifetime of newly issued OAuth access tokens (minutes)."),
        new(
            AuthRefreshTokenTtlDays,
            "auth",
            SettingTiers.Live,
            SettingValueTypes.Int,
            Min: 1,
            Max: 365,
            RequiresRestart: false,
            Sensitive: false,
            "Lifetime of newly issued OAuth refresh tokens (days)."),
        new(
            AuthAdminSessionTtlHours,
            "auth",
            SettingTiers.Live,
            SettingValueTypes.Int,
            Min: 1,
            Max: 168,
            RequiresRestart: false,
            Sensitive: false,
            "Lifetime of newly created Admin UI sessions (hours)."),

        // Sensitive live-apply (5)
        new(
            AuthEnableDynamicClientRegistration,
            "auth",
            SettingTiers.Sensitive,
            SettingValueTypes.Bool,
            Min: null,
            Max: null,
            RequiresRestart: false,
            Sensitive: true,
            "Enable RFC 7591 Dynamic Client Registration (POST /oauth/register)."),
        new(
            AuthAllowedRedirectUriPatterns,
            "auth",
            SettingTiers.Sensitive,
            SettingValueTypes.StringArray,
            Min: null,
            Max: null,
            RequiresRestart: false,
            Sensitive: true,
            "Allowlisted OAuth redirect URI patterns (http/https only)."),
        new(
            AuthMaxDynamicOAuthClients,
            "auth",
            SettingTiers.Sensitive,
            SettingValueTypes.Int,
            Min: 1,
            Max: 10000,
            RequiresRestart: false,
            Sensitive: true,
            "Maximum active dynamically registered OAuth clients."),
        new(
            AuthDynamicClientTtlDays,
            "auth",
            SettingTiers.Sensitive,
            SettingValueTypes.Int,
            Min: 1,
            Max: 365,
            RequiresRestart: false,
            Sensitive: true,
            "Lifetime of newly dynamically registered OAuth clients (days)."),
        new(
            AuthDcrRateLimitPerMinute,
            "auth",
            SettingTiers.Sensitive,
            SettingValueTypes.Int,
            Min: 1,
            Max: 120,
            RequiresRestart: false,
            Sensitive: true,
            "Per-IP rate limit for POST /oauth/register (requests per minute)."),

        // Restart-required (2)
        new(
            ProxySessionIdleMinutes,
            "proxy",
            SettingTiers.Restart,
            SettingValueTypes.Int,
            Min: 5,
            Max: 1440,
            RequiresRestart: true,
            Sensitive: false,
            "Idle timeout before stateful MCP HTTP sessions expire (minutes; restart required)."),
        new(
            ProxyMaxIdleSessionCount,
            "proxy",
            SettingTiers.Restart,
            SettingValueTypes.Int,
            Min: 10,
            Max: 10000,
            RequiresRestart: true,
            Sensitive: false,
            "Maximum tracked idle MCP HTTP sessions (restart required).")
    ];

    private static readonly Dictionary<string, SettingDescriptor> ByKey =
        All.ToDictionary(d => d.Key, StringComparer.Ordinal);

    public static bool TryGet(string? key, out SettingDescriptor descriptor)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            descriptor = null!;
            return false;
        }

        return ByKey.TryGetValue(key.Trim(), out descriptor!);
    }

    public static bool IsReadOnlyKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return false;
        }

        var trimmed = key.Trim();
        return trimmed.StartsWith("Host.", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("Security.", StringComparison.OrdinalIgnoreCase);
    }

    public static Dictionary<string, SettingSource> CreateDefaultSources(SettingSource source)
    {
        var map = new Dictionary<string, SettingSource>(All.Count, StringComparer.Ordinal);
        foreach (var descriptor in All)
        {
            map[descriptor.Key] = source;
        }

        return map;
    }

    public static string ToApiSource(SettingSource source) => source switch
    {
        SettingSource.Env => "env",
        SettingSource.Db => "db",
        _ => "default"
    };

    public static Result<object> ParseAndValidateValue(SettingDescriptor descriptor, JsonElement element)
    {
        ArgumentNullException.ThrowIfNull(descriptor);

        return descriptor.ValueType switch
        {
            SettingValueTypes.Int => ParseInt(descriptor, element),
            SettingValueTypes.Bool => ParseBool(descriptor, element),
            SettingValueTypes.StringArray => ParseStringArray(descriptor, element),
            _ => Result<object>.Failure(MuaraConstants.ErrorCodes.ValidationFailed, $"Unsupported setting type for '{descriptor.Key}'.")
        };
    }

    public static bool TryDeserializeDbValue(SettingDescriptor descriptor, string? valueJson, out object? value)
    {
        value = null;
        if (string.IsNullOrWhiteSpace(valueJson))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(valueJson, new JsonDocumentOptions { MaxDepth = 4 });
            var parsed = ParseAndValidateValue(descriptor, doc.RootElement);
            if (parsed.IsFailure)
            {
                return false;
            }

            value = parsed.Value;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public static string SerializeValue(object value) => value switch
    {
        int i => JsonSerializer.Serialize(i),
        bool b => JsonSerializer.Serialize(b),
        IReadOnlyList<string> list => JsonSerializer.Serialize(list),
        _ => JsonSerializer.Serialize(value)
    };

    public static bool AreValuesEqual(SettingDescriptor descriptor, object a, object b)
    {
        if (descriptor.ValueType == SettingValueTypes.StringArray &&
            a is IReadOnlyList<string> listA &&
            b is IReadOnlyList<string> listB)
        {
            if (listA.Count != listB.Count)
            {
                return false;
            }

            for (var i = 0; i < listA.Count; i++)
            {
                if (!string.Equals(listA[i], listB[i], StringComparison.Ordinal))
                {
                    return false;
                }
            }

            return true;
        }

        return Equals(a, b);
    }

    public static string FormatValueForAudit(SettingDescriptor descriptor, object value)
    {
        if (descriptor.ValueType == SettingValueTypes.StringArray && value is IReadOnlyList<string> list)
        {
            return $"{list.Count} pattern(s)";
        }

        return value switch
        {
            bool b => b ? "true" : "false",
            int i => i.ToString(CultureInfo.InvariantCulture),
            _ => value.ToString() ?? string.Empty
        };
    }

    private static Result<object> ParseInt(SettingDescriptor descriptor, JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Number || !element.TryGetInt32(out var value))
        {
            return Result<object>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Setting '{descriptor.Key}' must be an integer.");
        }

        if ((descriptor.Min.HasValue && value < descriptor.Min.Value) ||
            (descriptor.Max.HasValue && value > descriptor.Max.Value))
        {
            return Result<object>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Setting '{descriptor.Key}' must be between {descriptor.Min} and {descriptor.Max}.");
        }

        return Result<object>.Success(value);
    }

    private static Result<object> ParseBool(SettingDescriptor descriptor, JsonElement element)
    {
        if (element.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return Result<object>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Setting '{descriptor.Key}' must be a boolean.");
        }

        return Result<object>.Success(element.GetBoolean());
    }

    private static Result<object> ParseStringArray(SettingDescriptor descriptor, JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            return Result<object>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Setting '{descriptor.Key}' must be an array of strings.");
        }

        var count = element.GetArrayLength();
        if (count > RedirectUriPatternValidator.MaxPatterns)
        {
            return Result<object>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Setting '{descriptor.Key}' cannot contain more than {RedirectUriPatternValidator.MaxPatterns} patterns.");
        }

        var rawList = new List<string>(count);
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return Result<object>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    $"Every entry in '{descriptor.Key}' must be a string.");
            }

            rawList.Add(item.GetString() ?? string.Empty);
        }

        var validated = RedirectUriPatternValidator.ValidatePatterns(rawList);
        if (validated.IsFailure)
        {
            return Result<object>.Failure(validated.Error!);
        }

        return Result<object>.Success(validated.Value!.ToArray());
    }
}

public static partial class RedirectUriPatternValidator
{
    public const int MaxPatterns = 50;
    public const int MaxPatternLength = 256;

    [GeneratedRegex(@"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$", RegexOptions.CultureInvariant)]
    private static partial Regex DomainLabelChainRegex();

    public static Result<IReadOnlyList<string>> ValidatePatterns(IReadOnlyList<string>? rawPatterns)
    {
        if (rawPatterns is null || rawPatterns.Count == 0)
        {
            return Result<IReadOnlyList<string>>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "AllowedRedirectUriPatterns must contain at least 1 pattern.");
        }

        if (rawPatterns.Count > MaxPatterns)
        {
            return Result<IReadOnlyList<string>>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"AllowedRedirectUriPatterns cannot exceed {MaxPatterns} patterns.");
        }

        var result = new List<string>(rawPatterns.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var raw in rawPatterns)
        {
            var check = ValidateSinglePattern(raw);
            if (check.IsFailure)
            {
                return Result<IReadOnlyList<string>>.Failure(check.Error!);
            }

            var normalized = check.Value!;
            if (seen.Add(normalized))
            {
                result.Add(normalized);
            }
        }

        if (result.Count == 0)
        {
            return Result<IReadOnlyList<string>>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "AllowedRedirectUriPatterns must contain at least 1 valid pattern.");
        }

        return Result<IReadOnlyList<string>>.Success(result);
    }

    public static Result<string> ValidateSinglePattern(string? rawPattern)
    {
        if (string.IsNullOrWhiteSpace(rawPattern))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Redirect URI pattern cannot be empty.");
        }

        foreach (var ch in rawPattern)
        {
            if (char.IsControl(ch) || ch == '\\')
            {
                return Result<string>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "Redirect URI pattern contains invalid characters.");
            }
        }

        var pattern = rawPattern.Trim();
        if (pattern.Length > MaxPatternLength)
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Redirect URI pattern cannot exceed {MaxPatternLength} characters.");
        }

        if (string.Equals(pattern, "*", StringComparison.Ordinal))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Bare '*' redirect URI pattern is not allowed.");
        }

        var schemeSep = pattern.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep <= 0)
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Redirect URI pattern must start with http:// or https://.");
        }

        var scheme = pattern[..schemeSep];
        if (scheme.Contains('*', StringComparison.Ordinal) ||
            (!string.Equals(scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Redirect URI pattern must use http:// or https:// without wildcard schemes.");
        }

        var remainder = pattern[(schemeSep + 3)..];
        var slashIdx = remainder.IndexOf('/');
        var authority = slashIdx >= 0 ? remainder[..slashIdx] : remainder;
        var pathPattern = slashIdx >= 0 ? remainder[slashIdx..] : "/";

        if (string.IsNullOrEmpty(authority) ||
            authority.Contains('@', StringComparison.Ordinal) ||
            authority.Contains('?', StringComparison.Ordinal) ||
            authority.Contains('#', StringComparison.Ordinal) ||
            pathPattern.Contains('?', StringComparison.Ordinal) ||
            pathPattern.Contains('#', StringComparison.Ordinal))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Redirect URI pattern contains unsupported userinfo, query, or fragment components.");
        }

        if (!TryExtractHostAndPort(authority, out var host, out var port))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Redirect URI pattern authority is invalid.");
        }

        if (!IsValidHostPattern(host))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Redirect URI pattern host cannot be a bare wildcard.");
        }

        if (!IsValidPortPattern(port))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Redirect URI pattern port must be '*' or between 1 and 65535.");
        }

        return Result<string>.Success(pattern);
    }

    private static bool TryExtractHostAndPort(string authority, out string host, out string port)
    {
        host = string.Empty;
        port = string.Empty;

        if (authority.StartsWith('['))
        {
            var closeIdx = authority.IndexOf(']');
            if (closeIdx <= 1)
            {
                return false;
            }

            host = authority[..(closeIdx + 1)];
            if (closeIdx == authority.Length - 1)
            {
                return true;
            }

            if (authority[closeIdx + 1] != ':')
            {
                return false;
            }

            port = authority[(closeIdx + 2)..];
            return !string.IsNullOrEmpty(port);
        }

        var colonIdx = authority.LastIndexOf(':');
        if (colonIdx < 0)
        {
            host = authority;
            return !string.IsNullOrEmpty(host);
        }

        if (authority.IndexOf(':') != colonIdx)
        {
            return false;
        }

        host = authority[..colonIdx];
        port = authority[(colonIdx + 1)..];
        return !string.IsNullOrEmpty(host) && !string.IsNullOrEmpty(port);
    }

    private static bool IsValidHostPattern(string rawHost)
    {
        var host = rawHost.Trim();
        if (string.IsNullOrEmpty(host) || string.Equals(host, "*", StringComparison.Ordinal))
        {
            return false;
        }

        if (host.StartsWith('[') && host.EndsWith(']') && host.Length > 2)
        {
            var literal = host[1..^1];
            return !literal.Contains('*', StringComparison.Ordinal) &&
                   System.Net.IPAddress.TryParse(literal, out _);
        }

        if (host.StartsWith("*.", StringComparison.Ordinal))
        {
            var suffix = host[2..];
            return suffix.Contains('.', StringComparison.Ordinal) &&
                   !suffix.Contains('*', StringComparison.Ordinal) &&
                   DomainLabelChainRegex().IsMatch(suffix);
        }

        if (host.Contains('*', StringComparison.Ordinal))
        {
            return false;
        }

        return System.Net.IPAddress.TryParse(host, out _) || DomainLabelChainRegex().IsMatch(host.TrimEnd('.'));
    }

    private static bool IsValidPortPattern(string port)
    {
        if (string.IsNullOrEmpty(port) || string.Equals(port, "*", StringComparison.Ordinal))
        {
            return true;
        }

        return int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) &&
               parsed is >= 1 and <= 65535;
    }
}
