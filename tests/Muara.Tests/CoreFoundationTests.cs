using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Features.Profiles;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Core.Security;
using Xunit;

namespace Muara.Tests;

public sealed class CoreFoundationTests : IDisposable
{
    private readonly string _tempDir;

    public CoreFoundationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "muara-core-tests-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup on Windows SQLite handle release.
        }
    }

    [Fact]
    public async Task DbFirstSchemaInitializer_IsIdempotent_EnablesWal_AndSeedsDefaultProfile()
    {
        await using var sp = BuildServiceProvider(allowPrivateNetworkUpstreams: true);
        var initializer = sp.GetRequiredService<IDbFirstSchemaInitializer>();

        await initializer.InitializeAsync();
        await initializer.InitializeAsync();

        var dbFactory = sp.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
        await using var db = await dbFactory.CreateDbContextAsync();

        var defaultProfile = await db.Profiles.AsNoTracking().SingleAsync(p => p.Slug == MuaraConstants.DefaultProfileSlug);
        Assert.Equal(MuaraConstants.DefaultProfileId, defaultProfile.Id);
        Assert.True(defaultProfile.IsDefault);

        var conn = db.Database.GetDbConnection();
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode;";
        var mode = (string?)await cmd.ExecuteScalarAsync();
        Assert.Equal("wal", mode?.ToLowerInvariant());
    }

    [Fact]
    public void MuaraOptionsBinder_UsesReplaceSemantics_AndSupportsFailClosedEmptyArray()
    {
        var baseJson = """
        {
          "Muara": {
            "Auth": {
              "AllowedRedirectUriPatterns": [
                "https://*.google.com/*",
                "http://127.0.0.1:*/*",
                "http://localhost:*/*"
              ]
            }
          }
        }
        """;

        var overrideShorterJson = """
        {
          "Muara": {
            "Auth": {
              "AllowedRedirectUriPatterns": [
                "https://custom.example.com/callback"
              ]
            }
          }
        }
        """;

        var configReplaced = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(baseJson)))
            .AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(overrideShorterJson)))
            .Build();

        var bound = MuaraOptionsBinder.Bind(configReplaced);
        Assert.Equal(["https://custom.example.com/callback"], bound.Auth.AllowedRedirectUriPatterns);

        var failClosedJson = """
        {
          "Muara": {
            "Auth": {
              "AllowedRedirectUriPatterns": []
            }
          }
        }
        """;

        var configEmpty = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(baseJson)))
            .AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(failClosedJson)))
            .Build();

        var boundEmpty = MuaraOptionsBinder.Bind(configEmpty);
        Assert.Empty(boundEmpty.Auth.AllowedRedirectUriPatterns);

        var nullJson = """
        {
          "Muara": {
            "Auth": {
              "AllowedRedirectUriPatterns": null
            }
          }
        }
        """;

        var configNull = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(nullJson)))
            .Build();

        var boundNull = MuaraOptionsBinder.Bind(configNull);
        Assert.NotEmpty(boundNull.Auth.AllowedRedirectUriPatterns);
    }

    [Fact]
    public void OutputRedactor_ScrubsMuaraHaspraVaultraBearerAndPrivateKeys()
    {
        var redactor = new OutputRedactor();
        var pemBlock = "-----BEGIN " + "RSA PRIVATE KEY-----\nTEST_PLACEHOLDER_BODY\n-----END " + "RSA PRIVATE KEY-----";
        var raw =
            "Authorization: Bearer super_secret_token_12345 " +
            "\"Authorization\": \"Bearer abc12\" " +
            "mur_live_abc123XYZ haspra_live_def456UVW vlt_live_ghi789RST " +
            pemBlock;

        var scrubbed = redactor.Redact(raw);

        Assert.DoesNotContain("super_secret_token_12345", scrubbed);
        Assert.DoesNotContain("abc12", scrubbed);
        Assert.DoesNotContain("mur_live_abc123XYZ", scrubbed);
        Assert.DoesNotContain("haspra_live_def456UVW", scrubbed);
        Assert.DoesNotContain("vlt_live_ghi789RST", scrubbed);
        Assert.DoesNotContain("TEST_PLACEHOLDER_BODY", scrubbed);
        Assert.Contains("Authorization: Bearer [REDACTED]", scrubbed);
        Assert.Contains("\"Authorization\": \"Bearer [REDACTED]\"", scrubbed);
    }

    [Theory]
    [InlineData("file:///etc/passwd", false, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://169.254.169.254/latest/meta-data/", true, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://[fe80::1]/mcp", true, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://127.0.0.1:8101/mcp", false, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://127.0.0.1:8101/mcp", true, true, null)]
    [InlineData("http://100.64.10.5:5100/mcp", false, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://100.64.10.5:5100/mcp", true, true, null)]
    [InlineData("https://vaultra.example.com/mcp", false, true, null)]
    [InlineData("http://localhost./mcp", false, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://foo.localhost./mcp", false, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://host.docker.internal./mcp", false, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://[::ffff:169.254.169.254]/mcp", true, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://[64:ff9b::169.254.169.254]/mcp", true, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://[64:ff9b::8.8.8.8]/mcp", false, true, null)]
    [InlineData("http://[64:ff9b:1::1]/mcp", false, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://[64:ff9b:1::1]/mcp", true, true, null)]
    [InlineData("http://[2002:a9fe:a9fe::]/mcp", true, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://[2001::1]/mcp", true, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://[::169.254.169.254]/mcp", true, false, MuaraConstants.ErrorCodes.SsrfBlocked)]
    [InlineData("http://user:pass@example.com/mcp", false, false, MuaraConstants.ErrorCodes.ValidationFailed)]
    public void UpstreamUrlValidator_EnforcesSsrfAndPrivateNetworkOptIn(
        string url,
        bool allowPrivate,
        bool expectedSuccess,
        string? expectedErrorCode)
    {
        var result = UpstreamUrlValidator.ValidateUrl(url, allowPrivate);
        Assert.Equal(expectedSuccess, result.IsSuccess);
        if (!expectedSuccess)
        {
            Assert.Equal(expectedErrorCode, result.Error!.ErrorCode);
        }
    }

    [Fact]
    public void AesGcmSecretVault_RoundTrips_DetectsTampering_AndPersistsGeneratedMasterKey()
    {
        var opts = Options.Create(new MuaraOptions { DataDirectory = _tempDir });
        var vault1 = new AesGcmSecretVault(opts);

        var aad = AesGcmSecretVault.BuildUpstreamSecretAad("ups_test123");
        var enc = vault1.Encrypt("test-vault-" + "value-001", aad);
        Assert.True(enc.IsSuccess);

        var keyPath = Path.Combine(_tempDir, MuaraConstants.DefaultMasterKeyFileName);
        Assert.True(File.Exists(keyPath));

        // Second instance loads the persisted master.key and decrypts cleanly with matching AAD.
        var vault2 = new AesGcmSecretVault(opts);
        var dec = vault2.Decrypt(enc.Value!, aad);
        Assert.True(dec.IsSuccess);
        Assert.Equal("test-vault-" + "value-001", dec.Value);

        // Mismatched or missing AAD must fail authentication.
        Assert.Equal(
            MuaraConstants.ErrorCodes.SecretVaultError,
            vault2.Decrypt(enc.Value!, AesGcmSecretVault.BuildUpstreamSecretAad("ups_other")).Error!.ErrorCode);
        Assert.Equal(
            MuaraConstants.ErrorCodes.SecretVaultError,
            vault2.Decrypt(enc.Value!).Error!.ErrorCode);

        // Tampered ciphertext, nonce, and tag must fail authentication tag verification.
        var tamperedCipher = (byte[])enc.Value!.Ciphertext.Clone();
        tamperedCipher[0] ^= 0xFF;
        var tampered = vault2.Decrypt(new EncryptedSecretEnvelope(tamperedCipher, enc.Value.Nonce, enc.Value.Tag), aad);
        Assert.True(tampered.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.SecretVaultError, tampered.Error!.ErrorCode);

        var tamperedNonce = (byte[])enc.Value.Nonce.Clone();
        tamperedNonce[0] ^= 0xFF;
        Assert.Equal(
            MuaraConstants.ErrorCodes.SecretVaultError,
            vault2.Decrypt(new EncryptedSecretEnvelope(enc.Value.Ciphertext, tamperedNonce, enc.Value.Tag), aad).Error!.ErrorCode);

        var tamperedTag = (byte[])enc.Value.Tag.Clone();
        tamperedTag[0] ^= 0xFF;
        Assert.Equal(
            MuaraConstants.ErrorCodes.SecretVaultError,
            vault2.Decrypt(new EncryptedSecretEnvelope(enc.Value.Ciphertext, enc.Value.Nonce, tamperedTag), aad).Error!.ErrorCode);

        // Invalid nonce / tag lengths must fail cleanly.
        Assert.Equal(
            MuaraConstants.ErrorCodes.SecretVaultError,
            vault2.Decrypt(new EncryptedSecretEnvelope(enc.Value.Ciphertext, [1, 2], enc.Value.Tag), aad).Error!.ErrorCode);
        Assert.Equal(
            MuaraConstants.ErrorCodes.SecretVaultError,
            vault2.Decrypt(new EncryptedSecretEnvelope(enc.Value.Ciphertext, enc.Value.Nonce, [1, 2]), aad).Error!.ErrorCode);

        // Invalid configured MasterKey must throw InvalidOperationException without echoing input.
        const string badKeyInput = "not-a-valid-32-byte-key-passphrase";
        var badEnvOpts = Options.Create(new MuaraOptions
        {
            DataDirectory = _tempDir,
            Security = new SecurityOptions { MasterKey = badKeyInput }
        });
        var badEnvEx = Assert.Throws<InvalidOperationException>(() => new AesGcmSecretVault(badEnvOpts));
        Assert.DoesNotContain(badKeyInput, badEnvEx.Message);

        // Corrupt master.key file must throw InvalidOperationException.
        var corruptDir = Path.Combine(_tempDir, "corrupt-key-dir");
        Directory.CreateDirectory(corruptDir);
        File.WriteAllText(Path.Combine(corruptDir, MuaraConstants.DefaultMasterKeyFileName), "corrupted-key-material");
        Assert.Throws<InvalidOperationException>(() =>
            new AesGcmSecretVault(Options.Create(new MuaraOptions { DataDirectory = corruptDir })));
    }

    [Fact]
    public async Task MediatorSlices_UpsertUpstreamAndProfile_ValidatesAndPersistsAtomically()
    {
        var fakeAggregator = new StubCatalogAggregator(new Dictionary<string, int>(StringComparer.Ordinal)
        {
            ["vaultra"] = 3,
            ["haspra"] = 5
        });
        var fakeBreaker = new StubCircuitBreaker();

        await using var sp = BuildServiceProvider(
            allowPrivateNetworkUpstreams: true,
            extraServices: s =>
            {
                s.AddSingleton<IToolCatalogAggregator>(fakeAggregator);
                s.AddSingleton<IUpstreamCircuitBreaker>(fakeBreaker);
            });
        await sp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();

        await using var scope = sp.CreateAsyncScope();
        var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();

        // Validation failure returns Result.Failure without throwing.
        var invalid = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "INVALID SLUG!",
            DisplayName: "",
            Url: "http://127.0.0.1:8101/mcp"));
        Assert.True(invalid.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, invalid.Error!.ErrorCode);

        // Create Vaultra & Haspra upstreams.
        var vaultra = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "vaultra",
            DisplayName: "Vaultra",
            Url: "http://127.0.0.1:8101/mcp",
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: "test-bearer-" + "vaultra",
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            CallTimeoutSec: 30));
        Assert.True(vaultra.IsSuccess);
        Assert.True(vaultra.Value!.HasSecret);

        var haspra = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "haspra",
            DisplayName: "Haspra",
            Url: "http://127.0.0.1:5100/mcp",
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: "test-bearer-" + "haspra",
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            CallTimeoutSec: 180));
        Assert.True(haspra.IsSuccess);

        // CustomHeader upstream creation and header-name change guard.
        var customHeader = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "custom-api",
            DisplayName: "Custom API",
            Url: "http://127.0.0.1:5200/mcp",
            AuthType: MuaraConstants.AuthTypes.CustomHeader,
            AuthHeaderName: "X-Api-Key",
            SecretPlaintext: "test-header-" + "alpha"));
        Assert.True(customHeader.IsSuccess);
        Assert.Equal("X-Api-Key", customHeader.Value!.AuthHeaderName);
        Assert.True(customHeader.Value.HasSecret);

        var headerChangeBlocked = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "custom-api",
            DisplayName: "Custom API",
            Url: "http://127.0.0.1:5200/mcp",
            AuthType: MuaraConstants.AuthTypes.CustomHeader,
            AuthHeaderName: "X-Other-Key",
            SecretPlaintext: null));
        Assert.True(headerChangeBlocked.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, headerChangeBlocked.Error!.ErrorCode);

        // Cross-origin change without new secret or ClearSecret must fail.
        var crossOriginBlocked = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "vaultra",
            DisplayName: "Vaultra",
            Url: "http://127.0.0.1:9999/mcp",
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: null));
        Assert.True(crossOriginBlocked.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, crossOriginBlocked.Error!.ErrorCode);

        // AuthType change without new secret or ClearSecret must fail.
        var authTypeChangeBlocked = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "vaultra",
            DisplayName: "Vaultra",
            Url: "http://127.0.0.1:8101/mcp",
            AuthType: MuaraConstants.AuthTypes.CustomHeader,
            AuthHeaderName: "X-Token",
            SecretPlaintext: null));
        Assert.True(authTypeChangeBlocked.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, authTypeChangeBlocked.Error!.ErrorCode);

        // Same-origin path update preserves existing secret and clears circuit-breaker state.
        var sameOriginUpdated = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "vaultra",
            DisplayName: "Vaultra",
            Url: "http://127.0.0.1:8101/v2/mcp",
            AuthType: MuaraConstants.AuthTypes.Bearer,
            SecretPlaintext: null));
        Assert.True(sameOriginUpdated.IsSuccess);
        Assert.True(sameOriginUpdated.Value!.HasSecret);
        Assert.Contains("vaultra", fakeAggregator.EvictedSlugs);
        Assert.Contains("vaultra", fakeBreaker.RemovedSlugs);

        // Explicit ClearSecret removes secret cleanly.
        var cleared = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "custom-api",
            DisplayName: "Custom API",
            Url: "http://127.0.0.1:5200/mcp",
            AuthType: MuaraConstants.AuthTypes.CustomHeader,
            AuthHeaderName: "X-Api-Key",
            ClearSecret: true));
        Assert.True(cleared.IsSuccess);
        Assert.False(cleared.Value!.HasSecret);

        // GetUpstreamsQuery returns all upstreams.
        var upstreamsQuery = await mediator.SendAsync(new GetUpstreamsQuery());
        Assert.True(upstreamsQuery.IsSuccess);
        Assert.Equal(3, upstreamsQuery.Value!.Count);

        // UpsertProfileCommand with unknown slug fails validation.
        var unknownSlugProfile = await mediator.SendAsync(new UpsertProfileCommand(
            Slug: "bad-profile",
            DisplayName: "Bad",
            Description: null,
            UpstreamSlugs: ["does-not-exist"]));
        Assert.True(unknownSlugProfile.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, unknownSlugProfile.Error!.ErrorCode);

        // Create virtual profile "ide" containing only Vaultra (excluding Haspra).
        var ideProfile = await mediator.SendAsync(new UpsertProfileCommand(
            Slug: "ide",
            DisplayName: "IDE Profile",
            Description: "For Antigravity and Codex Desktop",
            UpstreamSlugs: ["vaultra"]));
        Assert.True(ideProfile.IsSuccess);
        Assert.Equal("/mcp/ide", ideProfile.Value!.EndpointPath);
        Assert.Equal(["vaultra"], ideProfile.Value.UpstreamSlugs);
        Assert.Equal(3, ideProfile.Value.ActiveToolCount);

        // Update existing profile with overlapping upstream sets (must not collide on EF tracked composite keys).
        var ideExpanded = await mediator.SendAsync(new UpsertProfileCommand(
            Slug: "ide",
            DisplayName: "IDE Profile Expanded",
            Description: "Overlapping update adding Haspra",
            UpstreamSlugs: ["vaultra", "haspra"]));
        Assert.True(ideExpanded.IsSuccess);
        Assert.Equal("IDE Profile Expanded", ideExpanded.Value!.DisplayName);
        Assert.Equal(["haspra", "vaultra"], ideExpanded.Value.UpstreamSlugs);

        var ideSwitched = await mediator.SendAsync(new UpsertProfileCommand(
            Slug: "ide",
            DisplayName: "IDE Profile Haspra Only",
            Description: "Switched to Haspra only",
            UpstreamSlugs: ["haspra"]));
        Assert.True(ideSwitched.IsSuccess);
        Assert.Equal("IDE Profile Haspra Only", ideSwitched.Value!.DisplayName);
        Assert.Equal(["haspra"], ideSwitched.Value.UpstreamSlugs);

        // Pause Haspra -> default profile keeps slug attached but excludes its tools from ActiveToolCount.
        Assert.True((await mediator.SendAsync(new ToggleUpstreamCommand("haspra", Enabled: false))).IsSuccess);
        var profilesQuery = await mediator.SendAsync(new GetProfilesQuery());
        Assert.True(profilesQuery.IsSuccess);
        var defaultDto = Assert.Single(profilesQuery.Value!, p => p.IsDefault);
        Assert.Contains("haspra", defaultDto.UpstreamSlugs);
        Assert.Contains("vaultra", defaultDto.UpstreamSlugs);
        Assert.Equal(3, defaultDto.ActiveToolCount);

        // Deleting default profile must be rejected by validator.
        var deleteDefault = await mediator.SendAsync(new DeleteProfileCommand(MuaraConstants.DefaultProfileSlug));
        Assert.True(deleteDefault.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, deleteDefault.Error!.ErrorCode);

        // Valid non-default profile deletion succeeds.
        var deleteIde = await mediator.SendAsync(new DeleteProfileCommand("ide"));
        Assert.True(deleteIde.IsSuccess);

        // DeleteUpstreamCommand evicts catalog and removes circuit-breaker entry.
        fakeAggregator.EvictedSlugs.Clear();
        fakeBreaker.RemovedSlugs.Clear();
        var deleteCustom = await mediator.SendAsync(new DeleteUpstreamCommand("custom-api"));
        Assert.True(deleteCustom.IsSuccess);
        Assert.Contains("custom-api", fakeAggregator.EvictedSlugs);
        Assert.Contains("custom-api", fakeBreaker.RemovedSlugs);
    }

    private ServiceProvider BuildServiceProvider(
        bool allowPrivateNetworkUpstreams,
        Action<IServiceCollection>? extraServices = null)
    {
        var config = new ConfigurationBuilder().Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMuaraCore(config, opts =>
        {
            opts.DataDirectory = _tempDir;
            opts.Security.AllowPrivateNetworkUpstreams = allowPrivateNetworkUpstreams;
        });
        extraServices?.Invoke(services);
        return services.BuildServiceProvider(validateScopes: true);
    }

    private sealed class StubCatalogAggregator(IReadOnlyDictionary<string, int> toolCounts) : IToolCatalogAggregator
    {
        public List<string> EvictedSlugs { get; } = [];
        public event EventHandler<string>? CatalogChanged;

        public Task RefreshAllAsync(CancellationToken ct = default) => Task.CompletedTask;

        public Task<UpstreamDiscoveryResult> RefreshUpstreamAsync(string upstreamSlug, CancellationToken ct = default) =>
            Task.FromResult(new UpstreamDiscoveryResult(true, null, null, 0, [], null, null));

        public Task<Result<AggregatedProfileCatalog>> GetProfileCatalogAsync(string profileSlug, CancellationToken ct = default) =>
            Task.FromResult(Result<AggregatedProfileCatalog>.Success(
                new AggregatedProfileCatalog(profileSlug, [], new Dictionary<string, ToolRouteEntry>(), [], [])));

        public Task<ModelContextProtocol.Protocol.CallToolResult> CallToolAsync(
            string profileSlug,
            string publicToolName,
            IReadOnlyDictionary<string, System.Text.Json.JsonElement>? arguments,
            CancellationToken ct = default) =>
            Task.FromResult(new ModelContextProtocol.Protocol.CallToolResult { IsError = true });

        public Task<ToolCallExecution> CallToolWithMetadataAsync(
            string profileSlug,
            string publicToolName,
            IReadOnlyDictionary<string, System.Text.Json.JsonElement>? arguments,
            CancellationToken ct = default) =>
            Task.FromResult(new ToolCallExecution(
                new ModelContextProtocol.Protocol.CallToolResult { IsError = true },
                UpstreamSlug: null,
                TransportType: null));

        public int GetDiscoveredToolCount(string upstreamSlug) =>
            toolCounts.TryGetValue(upstreamSlug, out var count) ? count : 0;

        public IReadOnlyList<ModelContextProtocol.Protocol.Tool> GetUpstreamToolsSnapshot(string upstreamSlug) => [];

        public void EvictUpstream(string upstreamSlug)
        {
            EvictedSlugs.Add(upstreamSlug);
            CatalogChanged?.Invoke(this, upstreamSlug);
        }
    }

    private sealed class StubCircuitBreaker : IUpstreamCircuitBreaker
    {
        public List<string> RemovedSlugs { get; } = [];

        public bool CanAttempt(string upstreamSlug) => true;
        public void RecordSuccess(string upstreamSlug) { }
        public void RecordFailure(string upstreamSlug, string errorCode) { }
        public void SetPaused(string upstreamSlug, bool paused) { }

        public void Remove(string upstreamSlug)
        {
            RemovedSlugs.Add(upstreamSlug);
        }

        public CircuitBreakerSnapshot GetSnapshot(string upstreamSlug) =>
            new(upstreamSlug, MuaraConstants.HealthStates.Unknown, 0, null, null, null);

        public IReadOnlyDictionary<string, CircuitBreakerSnapshot> GetAllSnapshots() =>
            new Dictionary<string, CircuitBreakerSnapshot>();
    }
}

[Collection("EnvVarMutation")]
public sealed class MuaraOptionsBinderEnvTests
{
    [Fact]
    public void MuaraOptionsBinder_AppliesEnvironmentVariableOverrides_WithReplaceSemantics()
    {
        var baseJson = """
        {
          "Muara": {
            "Host": {
              "PublicPort": 8200,
              "AllowedAdminHosts": ["localhost", "127.0.0.1"]
            }
          }
        }
        """;

        const string envPortKey = "Muara__Host__PublicPort";
        const string envHostKey = "Muara__Host__AllowedAdminHosts__0";
        var prevPort = Environment.GetEnvironmentVariable(envPortKey);
        var prevHost = Environment.GetEnvironmentVariable(envHostKey);
        try
        {
            Environment.SetEnvironmentVariable(envPortKey, "9200");
            Environment.SetEnvironmentVariable(envHostKey, "admin.internal");
            var configEnv = new ConfigurationBuilder()
                .AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(baseJson)))
                .AddEnvironmentVariables()
                .Build();

            var boundEnv = MuaraOptionsBinder.Bind(configEnv);
            Assert.Equal(9200, boundEnv.Host.PublicPort);
            Assert.Equal(["admin.internal"], boundEnv.Host.AllowedAdminHosts);
        }
        finally
        {
            Environment.SetEnvironmentVariable(envPortKey, prevPort);
            Environment.SetEnvironmentVariable(envHostKey, prevHost);
        }
    }
}
