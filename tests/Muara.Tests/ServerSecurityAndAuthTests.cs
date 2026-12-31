using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Security;
using Muara.Server.Services;
using Xunit;
using HostOptions = Muara.Core.Common.HostOptions;

namespace Muara.Tests;

public sealed class ServerSecurityAndAuthTests
{
    private const string TestPassphrase = "muara-local-test-phrase";

    [Fact]
    public void PassphraseHasher_RoundTrips_AndRejectsWeakOrMalformedHashes()
    {
        Assert.Throws<ArgumentException>(() => PassphraseHasher.Hash("short-pass"));

        var encoded = PassphraseHasher.Hash(TestPassphrase);
        Assert.StartsWith("pbkdf2-sha256$310000$", encoded, StringComparison.Ordinal);
        Assert.True(PassphraseHasher.IsValidHashFormat(encoded));
        Assert.True(PassphraseHasher.Verify(TestPassphrase, encoded));
        Assert.False(PassphraseHasher.Verify("wrong-test-passphrase", encoded));
        Assert.False(PassphraseHasher.Verify("", encoded));

        var parts = encoded.Split('$');
        Assert.False(PassphraseHasher.IsValidHashFormat($"pbkdf2-sha256$10000${parts[2]}${parts[3]}"));
        Assert.False(PassphraseHasher.IsValidHashFormat($"scrypt$310000${parts[2]}${parts[3]}"));
        Assert.False(PassphraseHasher.IsValidHashFormat("pbkdf2-sha256$310000$bad"));
        Assert.False(PassphraseHasher.IsValidHashFormat(null));
        Assert.False(PassphraseHasher.Verify(TestPassphrase, $"pbkdf2-sha256$10000${parts[2]}${parts[3]}"));
    }

    [Fact]
    public void TokenCrypto_Prefixes_RedactionAlignment_AndPkceS256()
    {
        var redactor = new OutputRedactor();

        var pat = TokenCrypto.GeneratePat();
        var at = TokenCrypto.GenerateAccessToken();
        var rt = TokenCrypto.GenerateRefreshToken();
        var sec = TokenCrypto.GenerateClientSecret();
        var clientId = TokenCrypto.GenerateClientId();
        var code = TokenCrypto.GenerateAuthCode();
        var sess = TokenCrypto.GenerateAdminSessionToken();

        Assert.StartsWith("mur_live_", pat, StringComparison.Ordinal);
        Assert.StartsWith("mur_at_", at, StringComparison.Ordinal);
        Assert.StartsWith("mur_rt_", rt, StringComparison.Ordinal);
        Assert.StartsWith("mur_sec_", sec, StringComparison.Ordinal);
        Assert.StartsWith("mur_client_", clientId, StringComparison.Ordinal);
        Assert.StartsWith("mur_code_", code, StringComparison.Ordinal);
        Assert.StartsWith("mur_sess_", sess, StringComparison.Ordinal);

        Assert.Equal(14, TokenCrypto.ExtractTokenPrefix(pat).Length);
        Assert.Equal("[REDACTED]", redactor.Redact(pat));
        Assert.Equal("[REDACTED]", redactor.Redact(at));
        Assert.Equal("[REDACTED]", redactor.Redact(rt));
        Assert.Equal("[REDACTED]", redactor.Redact(sec));
        Assert.Equal("[REDACTED]", redactor.Redact(code));
        Assert.Equal("[REDACTED]", redactor.Redact(sess));
        Assert.Equal(clientId, redactor.Redact(clientId));

        Assert.Equal(64, TokenCrypto.ComputeSha256Hex(pat).Length);
        Assert.True(TokenCrypto.FixedTimeEquals("alpha-value", "alpha-value"));
        Assert.False(TokenCrypto.FixedTimeEquals("alpha-value", "alpha-val"));
        Assert.False(TokenCrypto.FixedTimeEquals(null, "alpha-value"));

        var verifier = new string('a', 43);
        var challenge = TokenCrypto.ComputePkceS256Challenge(verifier);
        Assert.True(TokenCrypto.VerifyPkceS256(verifier, challenge));
        Assert.False(TokenCrypto.VerifyPkceS256(new string('b', 43), challenge));
        Assert.False(TokenCrypto.VerifyPkceS256(new string('a', 42), challenge));
        Assert.False(TokenCrypto.VerifyPkceS256(new string('a', 129), challenge));
        Assert.False(TokenCrypto.VerifyPkceS256(verifier, "short"));
    }

    [Fact]
    public void RedirectUriValidator_ValidatesWildcardsLoopbackTrailingDotsAndCspOrigins()
    {
        IReadOnlyList<string> patterns =
        [
            "https://*.google.com/*",
            "http://127.0.0.1:*/*",
            "http://localhost:*/*",
            "http://[::1]:*/*",
            "https://app.example.com/a/*"
        ];

        Assert.True(RedirectUriValidator.TryValidateRedirectUri("https://oauth.google.com/cb", patterns, out var googleUri, out _));
        Assert.Equal("https://oauth.google.com", RedirectUriValidator.TryGetSafeCspOrigin(googleUri));
        Assert.True(RedirectUriValidator.TryValidateRedirectUri("https://oauth.google.com./cb", patterns, out _, out _));
        Assert.True(RedirectUriValidator.TryValidateRedirectUri("http://127.0.0.1:8080/callback", patterns, out _, out _));
        Assert.True(RedirectUriValidator.TryValidateRedirectUri("http://127.0.0.1/callback", patterns, out _, out _));
        Assert.True(RedirectUriValidator.TryValidateRedirectUri("http://localhost/callback", patterns, out _, out _));
        Assert.True(RedirectUriValidator.TryValidateRedirectUri("http://[::1]:4321/cb", patterns, out var v6Uri, out _));
        Assert.Equal("http://[::1]:4321", RedirectUriValidator.TryGetSafeCspOrigin(v6Uri));

        // Subdomain & host bypass attempts.
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://google.com.evil.com/cb", patterns, out _, out _));
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://evilgoogle.com/cb", patterns, out _, out _));
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://google.com/cb", patterns, out _, out _));
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("http://evil.example/cb", patterns, out _, out _));

        // Userinfo, fragment, backslash, encoded separator, and path traversal.
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://user:pass@oauth.google.com/cb", patterns, out _, out _));
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://oauth.google.com/cb#frag", patterns, out _, out _));
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://oauth.google.com/cb#", patterns, out _, out _));
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://oauth.google.com/cb%2fevil", patterns, out _, out _));
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://oauth.google.com\\cb", patterns, out _, out _));
        Assert.False(RedirectUriValidator.TryValidateRedirectUri("https://app.example.com/a/../evil", patterns, out _, out _));

        // Unsafe CSP origins.
        Assert.False(RedirectUriValidator.IsSafeCspOrigin(null));
        Assert.False(RedirectUriValidator.IsSafeCspOrigin(new Uri("javascript:alert(1)")));
        Assert.False(RedirectUriValidator.IsSafeCspOrigin(new Uri("https://user@oauth.google.com/cb")));
        Assert.False(RedirectUriValidator.IsSafeCspOrigin(new Uri("https://oauth.google.com/cb#frag")));
    }

    [Fact]
    public void ClientIpResolver_NormalizesIpv4MappedIpv6_AndGatesCfConnectingIp()
    {
        var mappedLoopback = IPAddress.Parse("::ffff:127.0.0.1");
        Assert.Equal(IPAddress.Loopback, ClientIpResolver.Normalize(mappedLoopback));
        Assert.True(ClientIpResolver.IsLoopback(mappedLoopback));

        // Untrusted proxy settings ignore XFF and CF-Connecting-IP even from loopback peer.
        var untrustedCtx = new DefaultHttpContext();
        untrustedCtx.Connection.RemoteIpAddress = mappedLoopback;
        untrustedCtx.Request.Headers["X-Forwarded-For"] = "203.0.113.10";
        untrustedCtx.Request.Headers[ServerConstants.CfConnectingIpHeaderName] = "198.51.100.22";
        ClientIpResolver.CaptureDirectPeer(untrustedCtx);

        Assert.Equal("127.0.0.1", ClientIpResolver.ResolveClientIpKey(untrustedCtx, new HostOptions()));

        // Trusted Cloudflare + loopback peer honors single valid CF-Connecting-IP.
        var cfOptions = new HostOptions { TrustProxyHeaders = true, TrustCloudflareHeaders = true };
        Assert.Equal("198.51.100.22", ClientIpResolver.ResolveClientIpKey(untrustedCtx, cfOptions));

        // Comma-separated CF-Connecting-IP is ignored.
        var badCfCtx = new DefaultHttpContext();
        badCfCtx.Connection.RemoteIpAddress = IPAddress.Loopback;
        badCfCtx.Request.Headers[ServerConstants.CfConnectingIpHeaderName] = "198.51.100.22, 198.51.100.23";
        ClientIpResolver.CaptureDirectPeer(badCfCtx);
        Assert.Equal("127.0.0.1", ClientIpResolver.ResolveClientIpKey(badCfCtx, cfOptions));

        // Non-loopback peer cannot spoof CF-Connecting-IP even when TrustCloudflareHeaders is enabled.
        var externalCtx = new DefaultHttpContext();
        externalCtx.Connection.RemoteIpAddress = IPAddress.Parse("203.0.113.99");
        externalCtx.Request.Headers[ServerConstants.CfConnectingIpHeaderName] = "198.51.100.22";
        ClientIpResolver.CaptureDirectPeer(externalCtx);
        Assert.Equal("203.0.113.99", ClientIpResolver.ResolveClientIpKey(externalCtx, cfOptions));

        // IPv6 scope ID is rejected in CF-Connecting-IP.
        var scopedIpv6Ctx = new DefaultHttpContext();
        scopedIpv6Ctx.Connection.RemoteIpAddress = IPAddress.Loopback;
        scopedIpv6Ctx.Request.Headers[ServerConstants.CfConnectingIpHeaderName] = "fe80::1%12";
        ClientIpResolver.CaptureDirectPeer(scopedIpv6Ctx);
        Assert.Equal("127.0.0.1", ClientIpResolver.ResolveClientIpKey(scopedIpv6Ctx, cfOptions));

        // CF-Connecting-IP is ignored on non-public listener (e.g. admin port 8201).
        var adminServices = new ServiceCollection();
        adminServices.AddSingleton(new BoundPortsState { PublicPort = 8200, AdminPort = 8201 });
        using var adminSp = adminServices.BuildServiceProvider();
        var adminPortCtx = new DefaultHttpContext { RequestServices = adminSp };
        adminPortCtx.Connection.RemoteIpAddress = IPAddress.Loopback;
        adminPortCtx.Connection.LocalPort = 8201;
        adminPortCtx.Request.Headers[ServerConstants.CfConnectingIpHeaderName] = "198.51.100.22";
        ClientIpResolver.CaptureDirectPeer(adminPortCtx);
        Assert.Equal("127.0.0.1", ClientIpResolver.ResolveClientIpKey(adminPortCtx, cfOptions));
    }

    [Fact]
    public void AuthRateLimiter_BlocksAfterThreshold_ResetsAfterWindow_AndBoundsBuckets()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);
        var limiter = new AuthRateLimiter(maxFailures: 3, window: TimeSpan.FromSeconds(60), maxBuckets: 3, timeProvider: clock);

        Assert.False(limiter.RecordFailure("1.1.1.1"));
        Assert.False(limiter.RecordFailure("1.1.1.1"));
        Assert.True(limiter.RecordFailure("1.1.1.1"));
        Assert.True(limiter.IsRateLimited("1.1.1.1", out var retryAfter));
        Assert.InRange(retryAfter, 1, 60);

        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.False(limiter.IsRateLimited("1.1.1.1", out _));

        limiter.RecordFailure("10.0.0.1");
        limiter.RecordFailure("10.0.0.2");
        limiter.RecordFailure("10.0.0.3");
        limiter.RecordFailure("10.0.0.4");
        Assert.Equal(3, limiter.BucketCount);

        // Concurrent TryReserveAttempt strictly bounds in-flight slots against TOCTOU bursts.
        var burstLimiter = new AuthRateLimiter(maxFailures: 3, window: TimeSpan.FromSeconds(60));
        var reservedCount = 0;
        Parallel.For(0, 20, _ =>
        {
            if (burstLimiter.TryReserveAttempt("192.0.2.5", out _))
            {
                Interlocked.Increment(ref reservedCount);
            }
        });
        Assert.Equal(3, reservedCount);
        burstLimiter.ReleaseAttempt("192.0.2.5");
        Assert.True(burstLimiter.TryReserveAttempt("192.0.2.5", out _));
    }

    [Fact]
    public void CliCommands_VersionAndHashPassphrase_WorkWithoutSideEffects()
    {
        var versionOut = new StringWriter();
        var versionErr = new StringWriter();
        var vExit = CliCommands.TryExecute(["--version"], TextReader.Null, versionOut, versionErr, isInputRedirected: true);
        Assert.Equal(0, vExit);
        Assert.Contains($"Muara {MuaraVersion.Current}", versionOut.ToString(), StringComparison.Ordinal);

        var hashOut = new StringWriter();
        var hashErr = new StringWriter();
        var hExit = CliCommands.TryExecute(
            ["hash-passphrase"],
            new StringReader(TestPassphrase + "\r\n"),
            hashOut,
            hashErr,
            isInputRedirected: true);
        Assert.Equal(0, hExit);
        var encoded = hashOut.ToString().Trim();
        Assert.True(PassphraseHasher.Verify(TestPassphrase, encoded));

        var shortOut = new StringWriter();
        var shortErr = new StringWriter();
        var sExit = CliCommands.TryExecute(
            ["hash-passphrase"],
            new StringReader("too-short\n"),
            shortOut,
            shortErr,
            isInputRedirected: true);
        Assert.Equal(1, sExit);
        Assert.Empty(shortOut.ToString().Trim());

        Assert.Null(CliCommands.TryExecute(["serve"], TextReader.Null, TextWriter.Null, TextWriter.Null, isInputRedirected: true));
        Assert.Null(CliCommands.TryExecute([], TextReader.Null, TextWriter.Null, TextWriter.Null, isInputRedirected: true));
    }

    [Fact]
    public void ValidateStartupOptions_FailsClosedOnMissingPassphraseAndEqualPorts()
    {
        var bad = new MuaraOptions();
        var badErrors = MuaraHostBuilder.ValidateStartupOptions(bad, enableEphemeralTestPorts: false);
        Assert.Contains(badErrors, e => e.Contains("muara hash-passphrase", StringComparison.Ordinal));

        var equalPorts = new MuaraOptions
        {
            Host = new HostOptions { PublicPort = 8200, AdminPort = 8200 },
            Security = new SecurityOptions { OwnerPassphraseHash = PassphraseHasher.Hash(TestPassphrase) }
        };
        var portErrors = MuaraHostBuilder.ValidateStartupOptions(equalPorts, enableEphemeralTestPorts: false);
        Assert.Contains(portErrors, e => e.Contains("must not be equal", StringComparison.OrdinalIgnoreCase));

        var ephemeral = new MuaraOptions
        {
            Host = new HostOptions { PublicPort = 0, AdminPort = 0 },
            Security = new SecurityOptions { OwnerPassphraseHash = PassphraseHasher.Hash(TestPassphrase) }
        };
        Assert.Empty(MuaraHostBuilder.ValidateStartupOptions(ephemeral, enableEphemeralTestPorts: true));

        var badTtl = new MuaraOptions
        {
            Auth = new AuthOptions { AdminSessionTtlHours = 0 },
            Proxy = new ProxyOptions { HealthProbeIntervalSeconds = 2 },
            Security = new SecurityOptions { OwnerPassphraseHash = PassphraseHasher.Hash(TestPassphrase) }
        };
        var ttlErrors = MuaraHostBuilder.ValidateStartupOptions(badTtl, enableEphemeralTestPorts: false);
        Assert.Equal(2, ttlErrors.Count);
    }

    [Fact]
    public void DefaultAllowedRedirectUriPatterns_AcceptsVerifiedAiWebAndLoopback_AndRejectsSpoofs()
    {
        var patterns = new AuthOptions().AllowedRedirectUriPatterns;
        Assert.Equal(10, patterns.Count);

        string[] allowed =
        [
            "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test",
            "https://oauth-redirect.googleusercontent.com/a/test",
            "https://oauth.google.com/cb",
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.com/api/mcp/auth_callback",
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://chatgpt.com/connector/oauth/abc123",
            "http://127.0.0.1:43123/callback",
            "http://localhost:8080/callback",
            "http://[::1]:4321/cb"
        ];

        foreach (var uri in allowed)
        {
            Assert.True(RedirectUriValidator.TryValidateRedirectUri(uri, patterns, out _, out var err), $"Expected allow for {uri}: {err}");
        }

        string[] rejected =
        [
            "https://evil.googleusercontent.com/r/foo",
            "https://oauth-redirect.googleusercontent.com/other",
            "https://claude.ai/evil",
            "https://claude.ai/api/mcp/auth_callback/extra",
            "https://claude.com/evil",
            "https://chatgpt.com/evil",
            "https://google.com/cb"
        ];

        foreach (var uri in rejected)
        {
            Assert.False(RedirectUriValidator.TryValidateRedirectUri(uri, patterns, out _, out _), $"Expected reject for {uri}");
        }
    }

    [Fact]
    public async Task MuaraHostBuilder_EfCommandLoggingFilter_DefaultsToWarning_AndRespectsExplicitOverride()
    {
        const string efCategory = "Microsoft.EntityFrameworkCore.Database.Command";
        var hash = PassphraseHasher.Hash(TestPassphrase);
        var tempDir = Path.Combine(Path.GetTempPath(), "muara-log-test-" + Guid.NewGuid().ToString("N")[..8]);

        await using var defaultApp = MuaraHostBuilder.Build(
            [],
            opts =>
            {
                opts.DataDirectory = tempDir;
                opts.Host.PublicPort = 0;
                opts.Host.AdminPort = 0;
                opts.Security.OwnerPassphraseHash = hash;
            },
            enableEphemeralTestPorts: true,
            suppressDefaultLogging: false);

        var defaultRules = defaultApp.Services.GetRequiredService<IOptions<LoggerFilterOptions>>().Value.Rules;
        Assert.Contains(defaultRules, r => r.CategoryName == efCategory && r.LogLevel == LogLevel.Warning);

        await using var overrideApp = MuaraHostBuilder.Build(
            [$"--Logging:LogLevel:{efCategory}=Information"],
            opts =>
            {
                opts.DataDirectory = tempDir;
                opts.Host.PublicPort = 0;
                opts.Host.AdminPort = 0;
                opts.Security.OwnerPassphraseHash = hash;
            },
            enableEphemeralTestPorts: true,
            suppressDefaultLogging: false);

        var overrideRules = overrideApp.Services.GetRequiredService<IOptions<LoggerFilterOptions>>().Value.Rules;
        Assert.Contains(overrideRules, r => r.CategoryName == efCategory && r.LogLevel == LogLevel.Information);
        Assert.DoesNotContain(overrideRules, r => r.CategoryName == efCategory && r.LogLevel == LogLevel.Warning);
    }

    private sealed class ManualTimeProvider(DateTimeOffset startUtc) : TimeProvider
    {
        private DateTimeOffset _now = startUtc;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }
}
