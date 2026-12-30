using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Muara.Core.Data;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Endpoints;
using Muara.Server.Security;
using Xunit;

namespace Muara.Tests;

public sealed partial class EmbeddedAdminUiTests : IAsyncLifetime
{
    private const string OwnerPassphrase = "muara-embedded-ui-test-pass";

    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-ui-tests-" + Guid.NewGuid().ToString("N")[..10]);

    private WebApplication _app = null!;
    private HttpClient _publicClient = null!;
    private HttpClient _adminClient = null!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        var passphraseHash = PassphraseHasher.Hash(OwnerPassphrase);

        _app = MuaraHostBuilder.Build(
            args: [],
            configureOverride: opts =>
            {
                opts.DataDirectory = _tempDir;
                opts.Host.PublicBindAddress = "127.0.0.1";
                opts.Host.PublicPort = 0;
                opts.Host.AdminBindAddress = "127.0.0.1";
                opts.Host.AdminPort = 0;
                opts.Security.OwnerPassphraseHash = passphraseHash;
            },
            enableEphemeralTestPorts: true,
            suppressDefaultLogging: true);

        var schemaInit = _app.Services.GetRequiredService<IDbFirstSchemaInitializer>();
        await schemaInit.InitializeAsync();
        await _app.StartAsync();

        var boundPorts = _app.Services.GetRequiredService<BoundPortsState>();
        Assert.True(boundPorts.PublicPort > 0);
        Assert.True(boundPorts.AdminPort > 0);
        Assert.NotEqual(boundPorts.PublicPort, boundPorts.AdminPort);

        _publicClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{boundPorts.PublicPort}")
        };
        _adminClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{boundPorts.AdminPort}")
        };
    }

    public async Task DisposeAsync()
    {
        _publicClient.Dispose();
        _adminClient.Dispose();
        await _app.StopAsync();
        await _app.DisposeAsync();

        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best-effort temp cleanup when SQLite WAL handles release asynchronously.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort temp cleanup.
        }
    }

    [Fact]
    public void EmbeddedResources_ExistAndPassStaticSecurityAndBrandChecks()
    {
        var assembly = typeof(AdminUiAssets).Assembly;
        var names = assembly.GetManifestResourceNames();

        Assert.Contains(AdminUiAssets.IndexResourceName, names);
        Assert.Contains(AdminUiAssets.CssResourceName, names);
        Assert.Contains(AdminUiAssets.JsResourceName, names);

        var indexHtml = ReadResourceText(assembly, AdminUiAssets.IndexResourceName);
        var cssText = ReadResourceText(assembly, AdminUiAssets.CssResourceName);
        var jsText = ReadResourceText(assembly, AdminUiAssets.JsResourceName);

        // Brand invariants: strictly "Muara", never "Muara MCP".
        Assert.Contains("<title>Muara</title>", indexHtml, StringComparison.Ordinal);
        foreach (var (name, content) in new[]
        {
            ("index.html", indexHtml),
            ("css/app.css", cssText),
            ("js/app.js", jsText)
        })
        {
            Assert.DoesNotContain("crossorigin", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("{@html", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("outerHTML", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("dangerouslySetInnerHTML", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("document.write", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("new Function", content, StringComparison.OrdinalIgnoreCase);
            Assert.False(EvalCallRegex().IsMatch(content), $"Unexpected eval() call in embedded {name}.");
            Assert.DoesNotContain("Muara MCP", content, StringComparison.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain("innerHTML", indexHtml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("innerHTML", cssText, StringComparison.OrdinalIgnoreCase);

        // Compiled Svelte 5 runtime emits exactly two internal innerHTML references:
        // template cloning (n.innerHTML=...) and the attribute denylist (c!==`innerHTML`).
        var innerHtmlMatches = Regex.Matches(jsText, "innerHTML", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        Assert.Equal(2, innerHtmlMatches.Count);
        Assert.Contains("n.innerHTML=(t=e.replaceAll", jsText, StringComparison.Ordinal);
        Assert.Contains("c!==`innerHTML`", jsText, StringComparison.Ordinal);

        // If frontend source files are present in checkout, confirm zero app-authored innerHTML or {@html}.
        var frontendSrcDir = FindRepoFrontendSrcDirectory();
        if (frontendSrcDir is not null)
        {
            foreach (var file in Directory.EnumerateFiles(frontendSrcDir, "*.*", SearchOption.AllDirectories))
            {
                var source = File.ReadAllText(file);
                Assert.DoesNotContain("{@html", source, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("innerHTML", source, StringComparison.OrdinalIgnoreCase);
            }
        }

        // Strict URL allowlists (zero external CDNs, fonts, trackers, or runtime calls).
        Assert.Empty(ExtractUrls(indexHtml));

        foreach (var url in ExtractUrls(cssText))
        {
            Assert.Equal("https://tailwindcss.com", url);
        }

        var allowedExactJsUrls = new HashSet<string>(StringComparer.Ordinal)
        {
            "http://www.w3.org/2000/svg",
            "http://www.w3.org/1999/xhtml",
            "http://www.w3.org/1999/xlink",
            "http://127.0.0.1:3000/callback",
            "http://127.0.0.1:8101/mcp",
            "http://localhost:${t&&t",
            "https://."
        };

        foreach (var url in ExtractUrls(jsText))
        {
            var isAllowed = allowedExactJsUrls.Contains(url) ||
                            url.StartsWith("https://svelte.dev/e/", StringComparison.Ordinal);
            Assert.True(isAllowed, $"Unexpected URL in embedded js/app.js: '{url}'.");
        }
    }

    [Fact]
    public void AdminUiAssets_RenderIndexHtml_InjectsExactOnceAndFailsFastOnInvalidTemplates()
    {
        Assert.Matches("^[0-9a-f]{12}$", AdminUiAssets.BootAssetVersion);

        const string sampleNonce = "abc123_XYZ-7890";
        var rendered = AdminUiAssets.RenderIndexHtml(sampleNonce);

        Assert.Contains($"nonce=\"{sampleNonce}\"", rendered, StringComparison.Ordinal);
        Assert.Contains($"/assets/js/app.js?v={AdminUiAssets.BootAssetVersion}", rendered, StringComparison.Ordinal);
        Assert.Contains($"/assets/css/app.css?v={AdminUiAssets.BootAssetVersion}", rendered, StringComparison.Ordinal);

        // Attribute-order tolerance: src/href before type/rel, single quotes, self-closing link.
        const string reordered = """
            <!doctype html><html><head>
            <script src='/assets/js/app.js' type='module'></script>
            <link href='/assets/css/app.css' rel='stylesheet' />
            </head></html>
            """;
        var reorderedOut = AdminUiAssets.InjectSecurityAndVersion(reordered, sampleNonce, "0123456789ab");
        Assert.Contains($"<script nonce=\"{sampleNonce}\" src='/assets/js/app.js?v=0123456789ab' type='module'></script>", reorderedOut, StringComparison.Ordinal);
        Assert.Contains("<link href='/assets/css/app.css?v=0123456789ab' rel='stylesheet' />", reorderedOut, StringComparison.Ordinal);

        // Fail-fast on missing, duplicate, or pre-nonced tags.
        Assert.Throws<InvalidOperationException>(() =>
            AdminUiAssets.InjectSecurityAndVersion("<html><head></head></html>", sampleNonce, "0123456789ab"));
        Assert.Throws<InvalidOperationException>(() =>
            AdminUiAssets.InjectSecurityAndVersion(
                """<script src="/assets/js/app.js"></script><script src="/assets/js/app.js"></script><link rel="stylesheet" href="/assets/css/app.css">""",
                sampleNonce,
                "0123456789ab"));
        Assert.Throws<InvalidOperationException>(() =>
            AdminUiAssets.InjectSecurityAndVersion(
                """<script src="/assets/js/app.js"></script><link rel="stylesheet" href="/assets/css/app.css"><link rel="stylesheet" href="/assets/css/app.css">""",
                sampleNonce,
                "0123456789ab"));
        Assert.Throws<InvalidOperationException>(() =>
            AdminUiAssets.InjectSecurityAndVersion(
                """<script nonce="static" src="/assets/js/app.js"></script><link rel="stylesheet" href="/assets/css/app.css">""",
                sampleNonce,
                "0123456789ab"));
        Assert.Throws<ArgumentException>(() => AdminUiAssets.RenderIndexHtml("bad\"nonce"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("index.html")]
    [InlineData("../index.html")]
    [InlineData("css/../js/app.js")]
    [InlineData("CSS/app.css")]
    [InlineData("/css/app.css")]
    [InlineData("css/other.css")]
    [InlineData("js/other.js")]
    [InlineData("css/app.css/")]
    public void AdminUiAssets_TryGetAsset_RejectsUnlistedOrTraversalPaths(string? path)
    {
        Assert.False(AdminUiAssets.TryGetAsset(path, out var bytes, out var contentType));
        Assert.Empty(bytes);
        Assert.Equal(string.Empty, contentType);
    }

    [Fact]
    public void AdminUiAssets_TryGetAsset_ServesAllowlistedAssets()
    {
        Assert.True(AdminUiAssets.TryGetAsset("css/app.css", out var cssBytes, out var cssContentType));
        Assert.NotEmpty(cssBytes);
        Assert.Equal("text/css; charset=utf-8", cssContentType);

        Assert.True(AdminUiAssets.TryGetAsset("js/app.js", out var jsBytes, out var jsContentType));
        Assert.NotEmpty(jsBytes);
        Assert.Equal("text/javascript; charset=utf-8", jsContentType);
    }

    [Fact]
    public async Task DualPortHost_ServesAdminUiWithRotatingCspNonceAndIsolatesPublicPort()
    {
        // Admin root returns strict CSP, no-store, and rotating per-request nonces matching <script>.
        using var firstResp = await _adminClient.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, firstResp.StatusCode);
        Assert.Equal("text/html", firstResp.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", firstResp.Content.Headers.ContentType?.CharSet);
        Assert.Equal("no-store", firstResp.Headers.CacheControl?.ToString());
        Assert.Equal("no-cache", firstResp.Headers.Pragma.ToString());
        Assert.Equal("nosniff", firstResp.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", firstResp.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("same-origin", firstResp.Headers.GetValues("Referrer-Policy").Single());

        var csp1 = firstResp.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("default-src 'none'", csp1, StringComparison.Ordinal);
        Assert.Contains("style-src 'self'", csp1, StringComparison.Ordinal);
        Assert.Contains("img-src 'self' data:", csp1, StringComparison.Ordinal);
        Assert.Contains("font-src 'self'", csp1, StringComparison.Ordinal);
        Assert.Contains("connect-src 'self'", csp1, StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", csp1, StringComparison.Ordinal);
        Assert.Contains("base-uri 'none'", csp1, StringComparison.Ordinal);
        Assert.Contains("form-action 'self'", csp1, StringComparison.Ordinal);

        var nonce1Match = ScriptNonceCspRegex().Match(csp1);
        Assert.True(nonce1Match.Success, $"CSP header missing script-src nonce: {csp1}");
        var nonce1 = nonce1Match.Groups[1].Value;

        var html1 = await firstResp.Content.ReadAsStringAsync();
        Assert.Contains(
            $"<script nonce=\"{nonce1}\" type=\"module\" src=\"/assets/js/app.js?v={AdminUiAssets.BootAssetVersion}\"></script>",
            html1,
            StringComparison.Ordinal);
        Assert.Contains(
            $"<link rel=\"stylesheet\" href=\"/assets/css/app.css?v={AdminUiAssets.BootAssetVersion}\">",
            html1,
            StringComparison.Ordinal);

        using var secondResp = await _adminClient.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, secondResp.StatusCode);
        var csp2 = secondResp.Headers.GetValues("Content-Security-Policy").Single();
        var nonce2Match = ScriptNonceCspRegex().Match(csp2);
        Assert.True(nonce2Match.Success);
        var nonce2 = nonce2Match.Groups[1].Value;
        Assert.NotEqual(nonce1, nonce2);

        // Allowlisted admin assets succeed with nosniff and cache header.
        using var cssResp = await _adminClient.GetAsync($"/assets/css/app.css?v={AdminUiAssets.BootAssetVersion}");
        Assert.Equal(HttpStatusCode.OK, cssResp.StatusCode);
        Assert.Equal("text/css", cssResp.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", cssResp.Content.Headers.ContentType?.CharSet);
        Assert.Equal("nosniff", cssResp.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Contains("max-age=300", cssResp.Headers.CacheControl?.ToString(), StringComparison.Ordinal);

        using var jsResp = await _adminClient.GetAsync($"/assets/js/app.js?v={AdminUiAssets.BootAssetVersion}");
        Assert.Equal(HttpStatusCode.OK, jsResp.StatusCode);
        Assert.Equal("text/javascript", jsResp.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", jsResp.Content.Headers.ContentType?.CharSet);
        Assert.Equal("nosniff", jsResp.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Contains("max-age=300", jsResp.Headers.CacheControl?.ToString(), StringComparison.Ordinal);

        // Admin unlisted / traversal asset paths return hard 404.
        foreach (var badAdminPath in new[] { "/assets/index.html", "/assets/unknown.js", "/assets/css%2fapp.css", "/assets/..%2findex.html" })
        {
            using var badResp = await _adminClient.GetAsync(badAdminPath);
            Assert.Equal(HttpStatusCode.NotFound, badResp.StatusCode);
        }

        // Public port hard-404s root and all /assets/* paths.
        foreach (var publicPath in new[] { "/", "/assets/css/app.css", "/assets/js/app.js", "/assets/foo" })
        {
            using var pubResp = await _publicClient.GetAsync(publicPath);
            Assert.Equal(HttpStatusCode.NotFound, pubResp.StatusCode);
        }
    }

    private static string ReadResourceText(Assembly assembly, string logicalName)
    {
        using var stream = assembly.GetManifestResourceStream(logicalName);
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static string[] ExtractUrls(string text) =>
        [.. UrlRegex().Matches(text).Select(m => m.Value).Distinct(StringComparer.Ordinal)];

    private static string? FindRepoFrontendSrcDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "frontend", "src");
            if (Directory.Exists(candidate) && File.Exists(Path.Combine(dir.FullName, "Muara.slnx")))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        return null;
    }

    [GeneratedRegex("""https?://[^\s"'`<>),;]+""", RegexOptions.CultureInvariant)]
    private static partial Regex UrlRegex();

    [GeneratedRegex("""\beval\s*\(""", RegexOptions.CultureInvariant)]
    private static partial Regex EvalCallRegex();

    [GeneratedRegex("""script-src\s+'nonce-([A-Za-z0-9_-]+)'""", RegexOptions.CultureInvariant)]
    private static partial Regex ScriptNonceCspRegex();
}
