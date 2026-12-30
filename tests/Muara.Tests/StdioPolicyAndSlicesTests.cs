using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Proxy;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Security;
using Xunit;

namespace Muara.Tests;

public sealed class StdioPolicyAndSlicesTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-stdio-policy-" + Guid.NewGuid().ToString("N")[..10]);

    private readonly string _allowedWorkDir;

    public StdioPolicyAndSlicesTests()
    {
        Directory.CreateDirectory(_tempDir);
        _allowedWorkDir = Path.Combine(_tempDir, "work");
        Directory.CreateDirectory(_allowedWorkDir);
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
            // Best-effort cleanup.
        }
    }

    [Fact]
    public void StdioPolicy_EnforcesKillSwitch_Allowlist_LolBinBlock_Traversal_AndEnvRules()
    {
        // Kill-switch disabled (default) -> STDIO_DISABLED.
        var disabled = StdioUpstreamPolicy.Validate(
            new SecurityOptions { AllowStdioUpstreams = false, AllowedStdioCommands = ["node"] },
            "node",
            null,
            null,
            null,
            null,
            requireWorkingDirExists: false);
        Assert.True(disabled.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.StdioDisabled, disabled.Error!.ErrorCode);

        // Empty allowlist -> STDIO_COMMAND_BLOCKED.
        var emptyAllow = StdioUpstreamPolicy.Validate(
            new SecurityOptions { AllowStdioUpstreams = true, AllowedStdioCommands = [] },
            "node",
            null,
            null,
            null,
            null,
            requireWorkingDirExists: false);
        Assert.True(emptyAllow.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.StdioCommandBlocked, emptyAllow.Error!.ErrorCode);

        // Blocked shell / LOLBins fail closed even if mistakenly allowlisted (including bypass variants).
        foreach (var blocked in new[]
                 {
                     "cmd.exe", "cmd", "cmd.exe.", "cmd.exe:stream",
                     "powershell", "powershell.exe.com", "pwsh",
                     "wsl", "conhost", "forfiles", "pcalua", "wt",
                     "sh", "bash", "csh", "tcsh", "ksh", "mshta", "rundll32"
                 })
        {
            var res = StdioUpstreamPolicy.Validate(
                new SecurityOptions { AllowStdioUpstreams = true, AllowedStdioCommands = [blocked] },
                blocked,
                null,
                null,
                null,
                null,
                requireWorkingDirExists: false);
            Assert.True(res.IsFailure, $"Expected '{blocked}' to be blocked.");
            Assert.Equal(MuaraConstants.ErrorCodes.StdioCommandBlocked, res.Error!.ErrorCode);
        }

        // Bare allowlist name must not implicitly permit .cmd / .bat script wrappers.
        foreach (var wrapper in new[] { "node.cmd", "node.bat" })
        {
            var res = StdioUpstreamPolicy.Validate(
                new SecurityOptions { AllowStdioUpstreams = true, AllowedStdioCommands = ["node"] },
                wrapper,
                null,
                null,
                null,
                null,
                requireWorkingDirExists: false);
            Assert.True(res.IsFailure, $"Expected '{wrapper}' to be rejected for bare allowlist entry 'node'.");
            Assert.Equal(MuaraConstants.ErrorCodes.StdioCommandBlocked, res.Error!.ErrorCode);
        }

        // Relative path traversal rejected against bare allowlist entry.
        foreach (var rel in new[] { "./node", "sub/node", "../node" })
        {
            var res = StdioUpstreamPolicy.Validate(
                new SecurityOptions { AllowStdioUpstreams = true, AllowedStdioCommands = ["node"] },
                rel,
                null,
                null,
                null,
                null,
                requireWorkingDirExists: false);
            Assert.True(res.IsFailure);
            Assert.Equal(MuaraConstants.ErrorCodes.StdioCommandBlocked, res.Error!.ErrorCode);
        }

        // Working dir traversal & outside allowlisted root -> INVALID_WORKING_DIRECTORY.
        var securityWithRoot = new SecurityOptions
        {
            AllowStdioUpstreams = true,
            AllowedStdioCommands = ["node"],
            AllowedStdioWorkingDirs = [_allowedWorkDir]
        };

        var traversalDir = Path.Combine(_allowedWorkDir, "..", "escape");
        Assert.Equal(
            MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
            StdioUpstreamPolicy.Validate(securityWithRoot, "node", null, traversalDir, null, null, false).Error!.ErrorCode);

        var outsideDir = Path.Combine(_tempDir, "outside");
        Assert.Equal(
            MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
            StdioUpstreamPolicy.Validate(securityWithRoot, "node", null, outsideDir, null, null, false).Error!.ErrorCode);

        Assert.True(StdioUpstreamPolicy.Validate(securityWithRoot, "node", ["--version"], _allowedWorkDir, null, null, true).IsSuccess);

        // Forbidden env keys (including hijack vectors), overlapping plain/secret keys, and invalid characters.
        foreach (var badEnv in new[]
                 {
                     new Dictionary<string, string> { ["Muara__Security__MasterKey"] = "x" },
                     new Dictionary<string, string> { ["Muara__Host__PublicPort"] = "9999" },
                     new Dictionary<string, string> { ["Muara:Security:OwnerPassphraseHash"] = "x" },
                     new Dictionary<string, string> { ["PATH"] = "/tmp/evil" },
                     new Dictionary<string, string> { ["PATHEXT"] = ".JS" },
                     new Dictionary<string, string> { ["COMSPEC"] = "evil" },
                     new Dictionary<string, string> { ["LD_PRELOAD"] = "/tmp/evil.so" },
                     new Dictionary<string, string> { ["NODE_OPTIONS"] = "--require evil.js" },
                     new Dictionary<string, string> { ["DOTNET_STARTUP_HOOKS"] = "/tmp/evil.dll" },
                     new Dictionary<string, string> { ["BAD=KEY"] = "x" },
                     new Dictionary<string, string> { ["GOOD_KEY"] = "has\0null" }
                 })
        {
            var envRes = StdioUpstreamPolicy.Validate(securityWithRoot, "node", null, _allowedWorkDir, badEnv, null, false);
            Assert.True(envRes.IsFailure);
            Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, envRes.Error!.ErrorCode);
        }

        var overlapRes = StdioUpstreamPolicy.Validate(
            securityWithRoot,
            "node",
            null,
            _allowedWorkDir,
            new Dictionary<string, string> { ["SHARED_KEY"] = "plain" },
            new Dictionary<string, string> { ["shared_key"] = "secret" },
            false);
        if (OperatingSystem.IsWindows())
        {
            Assert.True(overlapRes.IsFailure);
            Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, overlapRes.Error!.ErrorCode);
        }

        var exactOverlapRes = StdioUpstreamPolicy.Validate(
            securityWithRoot,
            "node",
            null,
            _allowedWorkDir,
            new Dictionary<string, string> { ["SHARED_KEY"] = "plain" },
            new Dictionary<string, string> { ["SHARED_KEY"] = "secret" },
            false);
        Assert.True(exactOverlapRes.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, exactOverlapRes.Error!.ErrorCode);
    }

    [Fact]
    public async Task UpsertUpstreamHandler_StdioRoundTrip_EncryptsEnvSecrets_AndEnforcesMutationGuards()
    {
        const string secretValue = "super-secret-env-token-tc07";
        await using var sp = BuildServiceProvider(opts =>
        {
            opts.Security.AllowStdioUpstreams = true;
            opts.Security.AllowPrivateNetworkUpstreams = true;
            opts.Security.AllowedStdioCommands = ["node"];
            opts.Security.AllowedStdioWorkingDirs = [_allowedWorkDir];
        });

        await sp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
        await using var scope = sp.CreateAsyncScope();
        var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
        var dbFactory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<MuaraDbContext>>();

        var created = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "local-mcp",
            DisplayName: "Local Stdio MCP",
            Url: "https://ignored.example/mcp",
            TransportType: MuaraConstants.TransportTypes.Stdio,
            StdioCommand: "node",
            StdioArgs: ["server.js", "--port", "0"],
            StdioWorkingDir: _allowedWorkDir,
            StdioEnv: new Dictionary<string, string> { ["LOG_LEVEL"] = "warn" },
            StdioSecretEnv: new Dictionary<string, string> { ["API_TOKEN"] = secretValue }));

        Assert.True(created.IsSuccess);
        var dto = created.Value!;
        Assert.Equal(MuaraConstants.TransportTypes.Stdio, dto.TransportType);
        Assert.Equal(string.Empty, dto.Url);
        Assert.Equal(MuaraConstants.AuthTypes.None, dto.AuthType);
        Assert.True(dto.HasEnvSecrets);
        Assert.Equal(["server.js", "--port", "0"], dto.StdioArgs);
        Assert.Equal("warn", dto.StdioEnv!["LOG_LEVEL"]);

        var serializedDto = JsonSerializer.Serialize(dto);
        Assert.DoesNotContain(secretValue, serializedDto, StringComparison.Ordinal);
        Assert.DoesNotContain("API_TOKEN", serializedDto, StringComparison.Ordinal);

        await using (var db = await dbFactory.CreateDbContextAsync())
        {
            var entity = await db.Upstreams.AsNoTracking().SingleAsync(u => u.Slug == "local-mcp");
            Assert.NotNull(entity.EncryptedEnvSecret);
            Assert.NotNull(entity.EnvSecretNonce);
            Assert.NotNull(entity.EnvSecretTag);
            Assert.DoesNotContain(secretValue, Encoding.UTF8.GetString(entity.EncryptedEnvSecret!), StringComparison.Ordinal);
        }

        // TC-07: mutating command, args, or working dir while env secrets exist must fail closed.
        var changeArgs = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "local-mcp",
            DisplayName: "Local Stdio MCP",
            Url: string.Empty,
            TransportType: MuaraConstants.TransportTypes.Stdio,
            StdioCommand: "node",
            StdioArgs: ["other.js"],
            StdioWorkingDir: _allowedWorkDir));
        Assert.True(changeArgs.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, changeArgs.Error!.ErrorCode);

        var subWorkDir = Path.Combine(_allowedWorkDir, "sub");
        var changeWorkDir = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "local-mcp",
            DisplayName: "Local Stdio MCP",
            Url: string.Empty,
            TransportType: MuaraConstants.TransportTypes.Stdio,
            StdioCommand: "node",
            StdioArgs: ["server.js", "--port", "0"],
            StdioWorkingDir: subWorkDir));
        Assert.True(changeWorkDir.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, changeWorkDir.Error!.ErrorCode);

        // Switching stdio -> streamable_http while env secrets exist must fail closed without ClearEnvSecrets.
        var switchToHttpBlocked = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "local-mcp",
            DisplayName: "Local Stdio MCP",
            Url: "http://127.0.0.1:9100/mcp",
            TransportType: MuaraConstants.TransportTypes.StreamableHttp));
        Assert.True(switchToHttpBlocked.IsFailure);
        Assert.Equal(MuaraConstants.ErrorCodes.ValidationFailed, switchToHttpBlocked.Error!.ErrorCode);

        // Providing ClearEnvSecrets = true allows mutation and clears secret envelope.
        var cleared = await mediator.SendAsync(new UpsertUpstreamCommand(
            Slug: "local-mcp",
            DisplayName: "Local Stdio MCP",
            Url: string.Empty,
            TransportType: MuaraConstants.TransportTypes.Stdio,
            StdioCommand: "node",
            StdioArgs: ["other.js"],
            StdioWorkingDir: subWorkDir,
            ClearEnvSecrets: true));
        Assert.True(cleared.IsSuccess);
        Assert.False(cleared.Value!.HasEnvSecrets);
    }

    [Fact]
    public void StdioStderrRingBuffer_BoundsLinesAndBytes_AndRedactsSecrets()
    {
        var buffer = new StdioStderrRingBuffer(new OutputRedactor());
        var pem = "-----BEGIN " + "PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END " + "PRIVATE KEY-----";
        var longTail = new string('z', 400);

        for (var i = 1; i <= 100; i++)
        {
            buffer.AddLine($"line={i:D3} Authorization: Bearer leaked_tok_{i} mur_live_tok_{i} {longTail}");
        }

        buffer.AddLine(pem);

        var lines = buffer.GetLines();
        Assert.Equal(MuaraConstants.MaxStdioStderrLines, lines.Count);
        foreach (var line in lines)
        {
            Assert.True(Encoding.UTF8.GetByteCount(line) <= MuaraConstants.MaxStdioStderrLineBytes);
            Assert.DoesNotContain("leaked_tok_", line, StringComparison.Ordinal);
            Assert.DoesNotContain("mur_live_tok_", line, StringComparison.Ordinal);
            Assert.DoesNotContain("SECRET_KEY_BODY", line, StringComparison.Ordinal);
        }

        Assert.Contains("[REDACTED]", lines[^2], StringComparison.Ordinal);
        Assert.Contains("line=100", lines[^2], StringComparison.Ordinal);
    }

    [Fact]
    public void CliCommands_StdioArguments_ParseAndRejectInvalidFlagsWithoutStdout()
    {
        Assert.True(CliCommands.TryParseStdioArgs(["--stdio"], out var defaultSlug, out var err0));
        Assert.Equal(MuaraConstants.DefaultProfileSlug, defaultSlug);
        Assert.Null(err0);

        Assert.True(CliCommands.TryParseStdioArgs(["--stdio", "--profile", "ide"], out var ideSlug, out _));
        Assert.Equal("ide", ideSlug);

        Assert.True(CliCommands.TryParseStdioArgs(["--stdio", "--profile=ops_1"], out var opsSlug, out _));
        Assert.Equal("ops_1", opsSlug);

        Assert.Null(CliCommands.TryExecute(["--stdio", "--profile", "ide"], TextReader.Null, TextWriter.Null, TextWriter.Null, true));

        foreach (var badArgs in new[]
                 {
                     new[] { "--stdio", "--profile" },
                     new[] { "--stdio", "--profile", "INVALID!" },
                     new[] { "--stdio", "--profile", "../etc" },
                     new[] { "--stdio", "--profile", "sse" },
                     new[] { "--stdio", "--profile", "" },
                     new[] { "--stdio", "--profile", "a", "--profile", "b" },
                     new[] { "--stdio", "--unknown" }
                 })
        {
            var outWriter = new StringWriter();
            var errWriter = new StringWriter();
            var exitCode = CliCommands.TryExecute(badArgs, TextReader.Null, outWriter, errWriter, true);
            Assert.Equal(1, exitCode);
            Assert.Empty(outWriter.ToString());
            Assert.NotEmpty(errWriter.ToString().Trim());
        }
    }

    [Fact]
    public async Task AdminEndpoints_MapStdioErrorCodes_AndNeverEchoSecretEnv()
    {
        const string passphrase = "muara-admin-stdio-map-pass";
        const string envSecret = "admin-api-secret-env-987";

        await using var app = MuaraHostBuilder.Build(
            args: [],
            configureOverride: opts =>
            {
                opts.DataDirectory = _tempDir;
                opts.Host.PublicBindAddress = "127.0.0.1";
                opts.Host.PublicPort = 0;
                opts.Host.AdminBindAddress = "127.0.0.1";
                opts.Host.AdminPort = 0;
                opts.Security.OwnerPassphraseHash = PassphraseHasher.Hash(passphrase);
                opts.Security.AllowStdioUpstreams = false;
                opts.Security.AllowedStdioCommands = [];
            },
            enableEphemeralTestPorts: true,
            suppressDefaultLogging: true);

        await app.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
        await app.StartAsync();

        var boundPorts = app.Services.GetRequiredService<BoundPortsState>();
        using var client = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false
        })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{boundPorts.AdminPort}")
        };

        var loginResp = await client.PostAsJsonAsync("/admin/api/auth/login", new { passphrase });
        var loginRaw = await loginResp.Content.ReadAsStringAsync();
        Assert.True(loginResp.StatusCode == HttpStatusCode.OK, $"Expected 200 OK from login, got {(int)loginResp.StatusCode}: {loginRaw}");
        var cookie = loginResp.Headers.GetValues("Set-Cookie").First().Split(';')[0];
        var loginBody = JsonSerializer.Deserialize<JsonElement>(loginRaw);
        var csrf = loginBody.GetProperty("csrfNonce").GetString()!;

        using var req = new HttpRequestMessage(HttpMethod.Post, "/admin/api/upstreams")
        {
            Content = JsonContent.Create(new
            {
                slug = "stdio-disabled-check",
                displayName = "Stdio Disabled",
                transportType = "stdio",
                stdioCommand = "node",
                stdioSecretEnv = new Dictionary<string, string> { ["TOKEN"] = envSecret }
            })
        };
        req.Headers.Add("Cookie", cookie);
        req.Headers.Add(ServerConstants.CsrfHeaderName, csrf);

        var resp = await client.SendAsync(req);
        var bodyText = await resp.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        Assert.Contains(MuaraConstants.ErrorCodes.StdioDisabled, bodyText, StringComparison.Ordinal);
        Assert.DoesNotContain(envSecret, bodyText, StringComparison.Ordinal);

        // Also verify 400 mappings for STDIO_COMMAND_BLOCKED and INVALID_WORKING_DIRECTORY when enabled.
        await using var enabledApp = MuaraHostBuilder.Build(
            args: [],
            configureOverride: opts =>
            {
                opts.DataDirectory = _tempDir;
                opts.Host.PublicBindAddress = "127.0.0.1";
                opts.Host.PublicPort = 0;
                opts.Host.AdminBindAddress = "127.0.0.1";
                opts.Host.AdminPort = 0;
                opts.Security.OwnerPassphraseHash = PassphraseHasher.Hash(passphrase);
                opts.Security.AllowStdioUpstreams = true;
                opts.Security.AllowedStdioCommands = ["node"];
                opts.Security.AllowedStdioWorkingDirs = [_allowedWorkDir];
            },
            enableEphemeralTestPorts: true,
            suppressDefaultLogging: true);

        await enabledApp.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
        await enabledApp.StartAsync();

        var enabledPorts = enabledApp.Services.GetRequiredService<BoundPortsState>();
        using var enabledClient = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false
        })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{enabledPorts.AdminPort}")
        };

        using var blockedCmdReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/upstreams")
        {
            Content = JsonContent.Create(new
            {
                slug = "blocked-cmd",
                displayName = "Blocked Cmd",
                transportType = "stdio",
                stdioCommand = "cmd.exe"
            })
        };
        blockedCmdReq.Headers.Add("Cookie", cookie);
        blockedCmdReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);

        var blockedCmdResp = await enabledClient.SendAsync(blockedCmdReq);
        Assert.Equal(HttpStatusCode.BadRequest, blockedCmdResp.StatusCode);
        Assert.Contains(MuaraConstants.ErrorCodes.StdioCommandBlocked, await blockedCmdResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        using var badDirReq = new HttpRequestMessage(HttpMethod.Post, "/admin/api/upstreams")
        {
            Content = JsonContent.Create(new
            {
                slug = "bad-dir",
                displayName = "Bad Dir",
                transportType = "stdio",
                stdioCommand = "node",
                stdioWorkingDir = Path.Combine(_tempDir, "outside")
            })
        };
        badDirReq.Headers.Add("Cookie", cookie);
        badDirReq.Headers.Add(ServerConstants.CsrfHeaderName, csrf);

        var badDirResp = await enabledClient.SendAsync(badDirReq);
        Assert.Equal(HttpStatusCode.BadRequest, badDirResp.StatusCode);
        Assert.Contains(MuaraConstants.ErrorCodes.InvalidWorkingDirectory, await badDirResp.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    private ServiceProvider BuildServiceProvider(Action<MuaraOptions> configure)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMuaraCore(new ConfigurationBuilder().Build(), opts =>
        {
            opts.DataDirectory = _tempDir;
            configure(opts);
        });
        return services.BuildServiceProvider(validateScopes: true);
    }
}
