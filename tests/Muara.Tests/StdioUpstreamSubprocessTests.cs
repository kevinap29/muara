using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Contracts;
using Muara.Core.Data;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Proxy;
using Xunit;

namespace Muara.Tests;

internal static class StdioTestPaths
{
    public static string GetFakeStdioServerExecutablePath()
    {
        var baseDir = new DirectoryInfo(AppContext.BaseDirectory);
        // AppContext.BaseDirectory is .../tests/Muara.Tests/bin/<Config>/net10.0/
        var configName = baseDir.Parent?.Name ?? "Release";
        var testsDir = baseDir.Parent?.Parent?.Parent?.Parent?.FullName
            ?? throw new DirectoryNotFoundException("Unable to locate tests directory from AppContext.BaseDirectory.");

        var exeName = OperatingSystem.IsWindows()
            ? "Muara.Tests.FakeStdioServer.exe"
            : "Muara.Tests.FakeStdioServer";

        var primary = Path.Combine(testsDir, "Muara.Tests.FakeStdioServer", "bin", configName, "net10.0", exeName);
        if (File.Exists(primary))
        {
            return primary;
        }

        var fallbackConfig = string.Equals(configName, "Release", StringComparison.OrdinalIgnoreCase) ? "Debug" : "Release";
        var fallback = Path.Combine(testsDir, "Muara.Tests.FakeStdioServer", "bin", fallbackConfig, "net10.0", exeName);
        if (File.Exists(fallback))
        {
            return fallback;
        }

        throw new FileNotFoundException(
            $"Fake stdio test server executable not found at '{primary}' or '{fallback}'. Build Muara.slnx first.");
    }

    public static ProcessStartInfo CreateMuaraServerStdioStartInfo(
        string dataDirectory,
        IReadOnlyDictionary<string, string> environmentOverrides,
        params string[] args)
    {
        var exeName = OperatingSystem.IsWindows() ? "Muara.Server.exe" : "Muara.Server";
        var exePath = Path.Combine(AppContext.BaseDirectory, exeName);
        var dllPath = Path.Combine(AppContext.BaseDirectory, "Muara.Server.dll");

        ProcessStartInfo psi;
        if (File.Exists(exePath))
        {
            psi = new ProcessStartInfo(exePath);
        }
        else if (File.Exists(dllPath))
        {
            psi = new ProcessStartInfo("dotnet");
            psi.ArgumentList.Add(dllPath);
        }
        else
        {
            throw new FileNotFoundException($"Muara.Server binary not found in '{AppContext.BaseDirectory}'.");
        }

        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.RedirectStandardInput = true;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        psi.Environment["Muara__DataDirectory"] = dataDirectory;
        psi.Environment["DOTNET_ENVIRONMENT"] = "Production";
        // Ensure stale parent passphrase hash or stdio toggles never leak unpredictably into tests.
        psi.Environment.Remove("Muara__Security__OwnerPassphraseHash");
        psi.Environment.Remove("Muara__Security__AllowStdioUpstreams");
        foreach (var key in psi.Environment.Keys
                     .Where(k => k.StartsWith("Muara__Security__AllowedStdio", StringComparison.OrdinalIgnoreCase))
                     .ToList())
        {
            psi.Environment.Remove(key);
        }

        foreach (var (key, value) in environmentOverrides)
        {
            psi.Environment[key] = value;
        }

        return psi;
    }

    public static async Task WaitForFakeServerExitAsync(int timeoutMs = 5000)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (Environment.TickCount64 < deadline)
        {
            var procs = Process.GetProcessesByName("Muara.Tests.FakeStdioServer");
            var count = procs.Length;
            foreach (var proc in procs)
            {
                proc.Dispose();
            }

            if (count == 0)
            {
                return;
            }

            await Task.Delay(50).ConfigureAwait(false);
        }
    }
}

[Collection("EnvVarMutation")]
public sealed class StdioUpstreamSubprocessTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-stdio-subproc-" + Guid.NewGuid().ToString("N")[..10]);

    public StdioUpstreamSubprocessTests()
    {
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
            // Best-effort cleanup.
        }
    }

    [Fact]
    public async Task StdioUpstream_DiscoverCallAndDispose_CleansUpChildProcess()
    {
        var fakeExe = StdioTestPaths.GetFakeStdioServerExecutablePath();
        var options = Options.Create(new MuaraOptions
        {
            DataDirectory = _tempDir,
            Security = new SecurityOptions
            {
                AllowStdioUpstreams = true,
                AllowedStdioCommands = [fakeExe]
            },
            Proxy = new ProxyOptions
            {
                StdioShutdownTimeoutSeconds = 3
            }
        });

        await using (var client = new StdioUpstreamClient(options, new OutputRedactor(), NullLoggerFactory.Instance))
        {
            var target = new UpstreamTarget(
                Id: "ups_fake1",
                Slug: "fake-echo",
                DisplayName: "Fake Echo",
                Url: string.Empty,
                Enabled: true,
                AuthType: MuaraConstants.AuthTypes.None,
                AuthHeaderName: null,
                SecretPlaintext: null,
                ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
                DiscoveryTimeoutSec: 15,
                CallTimeoutSec: 15,
                ConfigFingerprint: "fp-tc03",
                TransportType: MuaraConstants.TransportTypes.Stdio,
                StdioCommand: fakeExe,
                StdioArgs: []);

            var discovery = await client.DiscoverToolsAsync(target);
            Assert.True(discovery.Reachable, discovery.Message);
            Assert.Equal("fake-stdio", discovery.ServerName);
            Assert.Contains(discovery.Tools, t => t.Name == "echo");

            var callResult = await client.CallToolAsync(
                target,
                "echo",
                new Dictionary<string, JsonElement>
                {
                    ["text"] = JsonSerializer.SerializeToElement("hello-stdio")
                },
                MuaraConstants.DefaultProfileSlug);

            Assert.NotEqual(true, callResult.IsError);
            Assert.True(callResult.StructuredContent.HasValue);
            Assert.Equal("hello-stdio", callResult.StructuredContent!.Value.GetProperty("echoed").GetString());
        }

        await StdioTestPaths.WaitForFakeServerExitAsync();
        var lingering = Process.GetProcessesByName("Muara.Tests.FakeStdioServer");
        try
        {
            Assert.Empty(lingering);
        }
        finally
        {
            foreach (var p in lingering)
            {
                p.Dispose();
            }
        }
    }

    [Fact]
    public async Task StdioUpstream_StderrBurstAndCrash_RedactsBoundsAndReturnsSafeGatewayError()
    {
        var fakeExe = StdioTestPaths.GetFakeStdioServerExecutablePath();
        var options = Options.Create(new MuaraOptions
        {
            DataDirectory = _tempDir,
            Security = new SecurityOptions
            {
                AllowStdioUpstreams = true,
                AllowedStdioCommands = [fakeExe]
            },
            Proxy = new ProxyOptions
            {
                StdioShutdownTimeoutSeconds = 3
            }
        });

        await using var client = new StdioUpstreamClient(options, new OutputRedactor(), NullLoggerFactory.Instance);
        var target = new UpstreamTarget(
            Id: "ups_fake_crash",
            Slug: "fake-crash",
            DisplayName: "Fake Crash",
            Url: string.Empty,
            Enabled: true,
            AuthType: MuaraConstants.AuthTypes.None,
            AuthHeaderName: null,
            SecretPlaintext: null,
            ToolPrefixMode: MuaraConstants.ToolPrefixModes.None,
            DiscoveryTimeoutSec: 15,
            CallTimeoutSec: 15,
            ConfigFingerprint: "fp-tc08",
            TransportType: MuaraConstants.TransportTypes.Stdio,
            StdioCommand: fakeExe);

        var discovery = await client.DiscoverToolsAsync(target);
        Assert.True(discovery.Reachable, discovery.Message);

        var burstResult = await client.CallToolAsync(
            target,
            "stderr_burst",
            new Dictionary<string, JsonElement>
            {
                ["lines"] = JsonSerializer.SerializeToElement(120)
            },
            MuaraConstants.DefaultProfileSlug);
        Assert.NotEqual(true, burstResult.IsError);

        // Allow async stderr reader callback to flush the burst.
        var deadline = Environment.TickCount64 + 2000;
        IReadOnlyList<string> capturedLines = [];
        while (Environment.TickCount64 < deadline)
        {
            capturedLines = client.GetRedactedStderr("fake-crash");
            if (capturedLines.Count >= MuaraConstants.MaxStdioStderrLines)
            {
                break;
            }

            await Task.Delay(25);
        }

        Assert.Equal(MuaraConstants.MaxStdioStderrLines, capturedLines.Count);
        foreach (var line in capturedLines)
        {
            Assert.True(Encoding.UTF8.GetByteCount(line) <= MuaraConstants.MaxStdioStderrLineBytes);
            Assert.DoesNotContain("fake_leak_token_999", line, StringComparison.Ordinal);
            Assert.DoesNotContain("mur_live_" + "abcdef1234567890", line, StringComparison.Ordinal);
        }

        Assert.Contains(capturedLines, l => l.Contains("[REDACTED]", StringComparison.Ordinal));

        var crashResult = await client.CallToolAsync(
            target,
            "crash",
            null,
            MuaraConstants.DefaultProfileSlug);

        Assert.True(crashResult.IsError);
        Assert.True(crashResult.StructuredContent.HasValue);
        var errorCode = crashResult.StructuredContent!.Value.GetProperty("errorCode").GetString();
        var errorMessage = crashResult.StructuredContent.Value.GetProperty("message").GetString() ?? string.Empty;
        Assert.Contains(errorCode, new[]
        {
            MuaraConstants.ErrorCodes.UpstreamOffline,
            MuaraConstants.ErrorCodes.UpstreamProtocolError
        });
        Assert.DoesNotContain("crash_secret_token", errorMessage, StringComparison.Ordinal);
        Assert.DoesNotContain("mur_live_" + "crash99999", errorMessage, StringComparison.Ordinal);
        Assert.DoesNotContain("Exception", errorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StdioUpstream_IsolatesParentEnvSentinels_AndInjectsDecryptedSecretEnvOnly()
    {
        const string sentinelMasterKey = "sentinel-master-key-do-not-leak-01";
        const string sentinelAwsSecret = "sentinel-aws-secret-do-not-leak-02";
        const string plainValue = "plain-value-123";
        const string secretValue = "secret-value-456";

        var fakeExe = StdioTestPaths.GetFakeStdioServerExecutablePath();
        var prevMaster = Environment.GetEnvironmentVariable("Muara__Security__MasterKey");
        var prevAws = Environment.GetEnvironmentVariable("AWS_SECRET_ACCESS_KEY");

        try
        {
            Environment.SetEnvironmentVariable("Muara__Security__MasterKey", sentinelMasterKey);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", sentinelAwsSecret);

            var services = new ServiceCollection();
            services.AddLogging();
            services.AddMuaraCore(new ConfigurationBuilder().Build(), opts =>
            {
                opts.DataDirectory = _tempDir;
                opts.Security.AllowStdioUpstreams = true;
                opts.Security.AllowedStdioCommands = [fakeExe];
                opts.Proxy.StdioShutdownTimeoutSeconds = 3;
            });
            services.AddMuaraProxy();

            await using var sp = services.BuildServiceProvider(validateScopes: true);
            await sp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();

            await using var scope = sp.CreateAsyncScope();
            var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
            var upsert = await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "env-check",
                DisplayName: "Env Check",
                Url: string.Empty,
                TransportType: MuaraConstants.TransportTypes.Stdio,
                StdioCommand: fakeExe,
                StdioEnv: new Dictionary<string, string> { ["MUARA_TEST_PLAIN"] = plainValue },
                StdioSecretEnv: new Dictionary<string, string> { ["MUARA_TEST_SECRET"] = secretValue }));

            Assert.True(upsert.IsSuccess, upsert.Error?.Message);
            Assert.True(upsert.Value!.HasEnvSecrets);

            var aggregator = sp.GetRequiredService<IToolCatalogAggregator>();
            var call = await aggregator.CallToolAsync(
                MuaraConstants.DefaultProfileSlug,
                "env_dump",
                new Dictionary<string, JsonElement>
                {
                    ["keys"] = JsonSerializer.SerializeToElement(new[]
                    {
                        "Muara__Security__MasterKey",
                        "AWS_SECRET_ACCESS_KEY",
                        "MUARA_TEST_PLAIN",
                        "MUARA_TEST_SECRET"
                    })
                });

            Assert.NotEqual(true, call.IsError);
            Assert.True(call.StructuredContent.HasValue);
            var payload = call.StructuredContent!.Value;
            var present = payload.GetProperty("present");
            var values = payload.GetProperty("values");

            Assert.False(present.GetProperty("Muara__Security__MasterKey").GetBoolean());
            Assert.False(present.GetProperty("AWS_SECRET_ACCESS_KEY").GetBoolean());
            Assert.True(present.GetProperty("MUARA_TEST_PLAIN").GetBoolean());
            Assert.True(present.GetProperty("MUARA_TEST_SECRET").GetBoolean());
            Assert.Equal(plainValue, values.GetProperty("MUARA_TEST_PLAIN").GetString());
            Assert.Equal(secretValue, values.GetProperty("MUARA_TEST_SECRET").GetString());
        }
        finally
        {
            Environment.SetEnvironmentVariable("Muara__Security__MasterKey", prevMaster);
            Environment.SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", prevAws);
        }
    }
}
