using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Muara.Server.Endpoints;

/// <summary>
/// Serves the compiled Operator Dashboard SPA strictly from assembly-embedded resources
/// with a deterministic boot-time SHA-256 asset version and per-request CSP nonce injection.
/// </summary>
internal static partial class AdminUiAssets
{
    internal const string IndexResourceName = "Muara.Server.wwwroot.index.html";
    internal const string CssResourceName = "Muara.Server.wwwroot.css.app.css";
    internal const string JsResourceName = "Muara.Server.wwwroot.js.app.js";

    private const string CssRelativePath = "css/app.css";
    private const string JsRelativePath = "js/app.js";
    private const string CssContentType = "text/css; charset=utf-8";
    private const string JsContentType = "text/javascript; charset=utf-8";
    private const int AssetVersionHexLength = 12;

    private static readonly Lazy<LoadedAssets> Cached = new(LoadAssets, LazyThreadSafetyMode.ExecutionAndPublication);

    internal static string BootAssetVersion => Cached.Value.Version;

    internal static bool TryGetAsset(string? relativePath, out byte[] bytes, out string contentType)
    {
        if (!string.IsNullOrEmpty(relativePath) &&
            Cached.Value.Allowlist.TryGetValue(relativePath, out var entry))
        {
            bytes = entry.Bytes;
            contentType = entry.ContentType;
            return true;
        }

        bytes = [];
        contentType = string.Empty;
        return false;
    }

    internal static string RenderIndexHtml(string nonce)
    {
        var assets = Cached.Value;
        return InjectSecurityAndVersion(assets.IndexHtml, nonce, assets.Version);
    }

    internal static string InjectSecurityAndVersion(string indexHtml, string nonce, string assetVersion)
    {
        ArgumentNullException.ThrowIfNull(indexHtml);
        ArgumentException.ThrowIfNullOrWhiteSpace(nonce);
        ArgumentException.ThrowIfNullOrWhiteSpace(assetVersion);

        if (!IsSafeToken(nonce))
        {
            throw new ArgumentException("CSP nonce contains unsupported characters.", nameof(nonce));
        }

        if (!IsSafeToken(assetVersion))
        {
            throw new ArgumentException("Asset version contains unsupported characters.", nameof(assetVersion));
        }

        var scriptMatches = AppScriptTagRegex().Matches(indexHtml);
        if (scriptMatches.Count != 1)
        {
            throw new InvalidOperationException(
                $"Expected exactly 1 embedded script tag for '/assets/{JsRelativePath}', found {scriptMatches.Count}.");
        }

        var scriptTag = scriptMatches[0].Value;
        if (NonceAttributeRegex().IsMatch(scriptTag))
        {
            throw new InvalidOperationException("Embedded index.html script tag must not contain a static nonce attribute.");
        }

        var scriptSrcMatches = ScriptSrcValueRegex().Matches(scriptTag);
        if (scriptSrcMatches.Count != 1)
        {
            throw new InvalidOperationException(
                $"Expected exactly 1 src attribute matching '/assets/{JsRelativePath}', found {scriptSrcMatches.Count}.");
        }

        var updatedScriptTag = ScriptSrcValueRegex().Replace(scriptTag, $"/assets/{JsRelativePath}?v={assetVersion}", 1);
        updatedScriptTag = ScriptOpenPrefixRegex().Replace(updatedScriptTag, $"<script nonce=\"{nonce}\"", 1);

        var html = string.Concat(
            indexHtml.AsSpan(0, scriptMatches[0].Index),
            updatedScriptTag,
            indexHtml.AsSpan(scriptMatches[0].Index + scriptMatches[0].Length));

        var linkMatches = AppStylesheetTagRegex().Matches(html);
        if (linkMatches.Count != 1)
        {
            throw new InvalidOperationException(
                $"Expected exactly 1 embedded stylesheet link tag for '/assets/{CssRelativePath}', found {linkMatches.Count}.");
        }

        var linkTag = linkMatches[0].Value;
        var linkHrefMatches = LinkHrefValueRegex().Matches(linkTag);
        if (linkHrefMatches.Count != 1)
        {
            throw new InvalidOperationException(
                $"Expected exactly 1 href attribute matching '/assets/{CssRelativePath}', found {linkHrefMatches.Count}.");
        }

        var updatedLinkTag = LinkHrefValueRegex().Replace(linkTag, $"/assets/{CssRelativePath}?v={assetVersion}", 1);

        return string.Concat(
            html.AsSpan(0, linkMatches[0].Index),
            updatedLinkTag,
            html.AsSpan(linkMatches[0].Index + linkMatches[0].Length));
    }

    private static LoadedAssets LoadAssets()
    {
        var assembly = typeof(AdminUiAssets).Assembly;
        var indexBytes = LoadRequiredResourceBytes(assembly, IndexResourceName);
        var cssBytes = LoadRequiredResourceBytes(assembly, CssResourceName);
        var jsBytes = LoadRequiredResourceBytes(assembly, JsResourceName);

        var indexHtml = Encoding.UTF8.GetString(indexBytes);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hasher.AppendData(cssBytes);
        hasher.AppendData(jsBytes);
        var fullHex = Convert.ToHexStringLower(hasher.GetHashAndReset());
        var version = fullHex[..AssetVersionHexLength];

        var allowlist = new Dictionary<string, (byte[] Bytes, string ContentType)>(StringComparer.Ordinal)
        {
            [CssRelativePath] = (cssBytes, CssContentType),
            [JsRelativePath] = (jsBytes, JsContentType)
        };

        return new LoadedAssets(indexHtml, version, allowlist);
    }

    private static byte[] LoadRequiredResourceBytes(Assembly assembly, string logicalName)
    {
        using var stream = assembly.GetManifestResourceStream(logicalName)
            ?? throw new InvalidOperationException(
                $"Required embedded Admin UI resource '{logicalName}' was not found in assembly '{assembly.GetName().Name}'.");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    private static bool IsSafeToken(string value)
    {
        foreach (var ch in value)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    [GeneratedRegex(
        """<script\b(?=[^>]*\bsrc\s*=\s*(["'])/assets/js/app\.js\1)[^>]*>""",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppScriptTagRegex();

    [GeneratedRegex(
        """<link\b(?=[^>]*\bhref\s*=\s*(["'])/assets/css/app\.css\1)[^>]*>""",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppStylesheetTagRegex();

    [GeneratedRegex("""^<script\b""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptOpenPrefixRegex();

    [GeneratedRegex("""\bnonce\s*=""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NonceAttributeRegex();

    [GeneratedRegex("""(?<=\bsrc\s*=\s*["'])/assets/js/app\.js(?=["'])""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptSrcValueRegex();

    [GeneratedRegex("""(?<=\bhref\s*=\s*["'])/assets/css/app\.css(?=["'])""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LinkHrefValueRegex();

    private sealed record LoadedAssets(
        string IndexHtml,
        string Version,
        Dictionary<string, (byte[] Bytes, string ContentType)> Allowlist);
}
