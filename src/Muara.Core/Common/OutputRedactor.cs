using System.Text.RegularExpressions;

namespace Muara.Core.Common;

public interface IOutputRedactor
{
    string Redact(string input);
}

public sealed partial class OutputRedactor : IOutputRedactor
{
    private const string RedactedPlaceholder = "[REDACTED]";
    private const int MatchTimeoutMs = 2000;

    [GeneratedRegex(
        @"mur_(?:live|at|rt|sec|code|sess|poll)_[A-Za-z0-9_\-]+",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: MatchTimeoutMs)]
    private static partial Regex MuaraTokenRegex();

    [GeneratedRegex(
        @"haspra_(?:live|at|rt|secret|code|poll)_[A-Za-z0-9_\-]+",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: MatchTimeoutMs)]
    private static partial Regex HaspraTokenRegex();

    [GeneratedRegex(
        @"vlt_(?:live|at|rt|sec|code|sess|poll)_[A-Za-z0-9_\-]+",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: MatchTimeoutMs)]
    private static partial Regex VaultraTokenRegex();

    [GeneratedRegex(
        @"(\bAuthorization""?(?>\s*):(?>\s*)""?Bearer(?>\s+))[A-Za-z0-9._\-~+/=]+",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        matchTimeoutMilliseconds: MatchTimeoutMs)]
    private static partial Regex AuthBearerRegex();

    [GeneratedRegex(
        @"\b(Bearer(?>\s+))[A-Za-z0-9._\-~+/=]{12,}",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        matchTimeoutMilliseconds: MatchTimeoutMs)]
    private static partial Regex BareBearerRegex();

    [GeneratedRegex(
        @"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----(?:(?!-----BEGIN )[\s\S]){0,65536}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: MatchTimeoutMs)]
    private static partial Regex PrivateKeyBlockRegex();

    [GeneratedRegex(
        @"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: MatchTimeoutMs)]
    private static partial Regex PrivateKeyHeaderRegex();

    public string Redact(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        try
        {
            var result = PrivateKeyBlockRegex().Replace(input, RedactedPlaceholder);
            result = PrivateKeyHeaderRegex().Replace(result, RedactedPlaceholder);
            result = AuthBearerRegex().Replace(result, $"$1{RedactedPlaceholder}");
            result = BareBearerRegex().Replace(result, $"$1{RedactedPlaceholder}");
            result = MuaraTokenRegex().Replace(result, RedactedPlaceholder);
            result = HaspraTokenRegex().Replace(result, RedactedPlaceholder);
            result = VaultraTokenRegex().Replace(result, RedactedPlaceholder);
            return result;
        }
        catch (RegexMatchTimeoutException)
        {
            return RedactedPlaceholder;
        }
    }
}
