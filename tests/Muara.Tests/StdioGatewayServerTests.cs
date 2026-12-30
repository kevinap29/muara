using System.Diagnostics;
using System.IO.Pipelines;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Muara.Core;
using Muara.Core.Common;
using Muara.Core.Data;
using Muara.Core.Features.Upstreams;
using Muara.Core.Mediator;
using Muara.Proxy;
using Muara.Server;
using Muara.Server.Services;
using Muara.Server.Stdio;
using Xunit;

namespace Muara.Tests;

[Collection("EnvVarMutation")]
public sealed class StdioGatewayServerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(
        Path.GetTempPath(),
        "muara-stdio-gw-" + Guid.NewGuid().ToString("N")[..10]);

    public StdioGatewayServerTests()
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
    public async Task StdioHandlers_DiRegistration_WithStreamNullTransport_ResolvesCleanly()
    {
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = [] });
        builder.Logging.ClearProviders();
        builder.Services.AddMuaraCore(builder.Configuration, opts =>
        {
            opts.DataDirectory = _tempDir;
        });
        builder.Services.AddMuaraProxy();
        builder.Services.AddSingleton<AdminEventBroadcaster>();
        builder.Services.AddSingleton<IAuditLogWriter, AuditLogWriter>();
        builder.Services.AddSingleton(new StdioSessionProfile(MuaraConstants.DefaultProfileSlug));
        builder.Services.AddSingleton<StdioSessionNotifier>();

        // Uses WithStreamServerTransport(Stream.Null, Stream.Null) so host stdin is never touched.
        builder.Services
            .AddMcpServer(opts =>
            {
                opts.ServerInfo = new Implementation
                {
                    Name = MuaraConstants.ProductName,
                    Version = MuaraVersion.Current
                };
                opts.Capabilities = new ServerCapabilities
                {
                    Tools = new ToolsCapability { ListChanged = true }
                };
            })
            .WithStreamServerTransport(Stream.Null, Stream.Null)
            .ConfigureMuaraStdioHandlers(MuaraConstants.DefaultProfileSlug);

        var host = builder.Build();
        try
        {
            await host.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
            var mcpServer = host.Services.GetRequiredService<McpServer>();
            var notifier = host.Services.GetRequiredService<StdioSessionNotifier>();
            Assert.NotNull(mcpServer);
            Assert.NotNull(notifier);
            Assert.Null(host.Services.GetService<Microsoft.AspNetCore.Http.IHttpContextAccessor>());
        }
        finally
        {
            if (host.Services is IAsyncDisposable asyncServices)
            {
                await asyncServices.DisposeAsync();
            }
            else
            {
                host.Dispose();
            }
        }
    }

    [Fact]
    public async Task StdioHandlers_StreamPipeRoundTrip_ExecutesToolsAndWritesAuditLog()
    {
        var fakeExe = StdioTestPaths.GetFakeStdioServerExecutablePath();
        var clientToServer = new Pipe();
        var serverToClient = new Pipe();

        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = [] });
        builder.Logging.ClearProviders();
        builder.Services.AddMuaraCore(builder.Configuration, opts =>
        {
            opts.DataDirectory = _tempDir;
            opts.Security.AllowStdioUpstreams = true;
            opts.Security.AllowedStdioCommands = [fakeExe];
            opts.Proxy.StdioShutdownTimeoutSeconds = 3;
        });
        builder.Services.AddMuaraProxy();
        builder.Services.AddSingleton<AdminEventBroadcaster>();
        builder.Services.AddSingleton<IAuditLogWriter, AuditLogWriter>();
        builder.Services.AddSingleton(new StdioSessionProfile(MuaraConstants.DefaultProfileSlug));
        builder.Services.AddSingleton<StdioSessionNotifier>();
        builder.Services
            .AddMcpServer(opts =>
            {
                opts.ServerInfo = new Implementation
                {
                    Name = MuaraConstants.ProductName,
                    Version = MuaraVersion.Current
                };
                opts.Capabilities = new ServerCapabilities
                {
                    Tools = new ToolsCapability { ListChanged = true }
                };
            })
            .WithStreamServerTransport(clientToServer.Reader.AsStream(), serverToClient.Writer.AsStream())
            .ConfigureMuaraStdioHandlers(MuaraConstants.DefaultProfileSlug);

        var host = builder.Build();
        try
        {
            await host.Services.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
            await using (var scope = host.Services.CreateAsyncScope())
            {
                var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
                var upsert = await mediator.SendAsync(new UpsertUpstreamCommand(
                    Slug: "pipe-echo",
                    DisplayName: "Pipe Echo",
                    Url: string.Empty,
                    TransportType: MuaraConstants.TransportTypes.Stdio,
                    StdioCommand: fakeExe));
                Assert.True(upsert.IsSuccess, upsert.Error?.Message);
            }

            await host.StartAsync();

            var utf8NoBom = new UTF8Encoding(false);
            using var toServer = new StreamWriter(clientToServer.Writer.AsStream(), utf8NoBom) { AutoFlush = true, NewLine = "\n" };
            using var fromServer = new StreamReader(serverToClient.Reader.AsStream(), utf8NoBom);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await toServer.WriteLineAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"tc12-test","version":"1.0.0"}}}""");
            var initResp = await ReadResponseForIdAsync(fromServer, 1, cts.Token);
            Assert.Equal(MuaraConstants.ProductName, initResp.GetProperty("result").GetProperty("serverInfo").GetProperty("name").GetString());

            await toServer.WriteLineAsync("""{"jsonrpc":"2.0","method":"notifications/initialized"}""");
            await toServer.WriteLineAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""");
            var listResp = await ReadResponseForIdAsync(fromServer, 2, cts.Token);
            Assert.Contains(
                listResp.GetProperty("result").GetProperty("tools").EnumerateArray(),
                t => t.GetProperty("name").GetString() == "echo");

            await toServer.WriteLineAsync("""{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"pipe-ok"}}}""");
            var callResp = await ReadResponseForIdAsync(fromServer, 3, cts.Token);
            Assert.Equal(
                "pipe-ok",
                callResp.GetProperty("result").GetProperty("structuredContent").GetProperty("echoed").GetString());

            toServer.Dispose();
            await host.StopAsync(cts.Token);

            var dbFactory = host.Services.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
            await using var db = await dbFactory.CreateDbContextAsync();
            var audit = await db.AuditLogs.AsNoTracking().SingleAsync(a => a.ToolName == "echo");
            Assert.Equal(ServerConstants.ActorTypes.StdioLocal, audit.ActorType);
            Assert.Equal(MuaraConstants.TransportTypes.Stdio, audit.TransportType);
            Assert.Equal(ServerConstants.Decisions.Allow, audit.Decision);
        }
        finally
        {
            if (host.Services is IAsyncDisposable asyncServices)
            {
                await asyncServices.DisposeAsync();
            }
            else
            {
                host.Dispose();
            }
        }
    }

    [Fact]
    public async Task MuaraStdioSubprocess_EndToEndJsonRpc_KeepsStdoutPureAndExitsCleanlyOnEof()
    {
        var fakeExe = StdioTestPaths.GetFakeStdioServerExecutablePath();

        // Pre-seed SQLite DB with a fake stdio upstream (without OwnerPassphraseHash).
        var seedServices = new ServiceCollection();
        seedServices.AddLogging();
        seedServices.AddMuaraCore(new ConfigurationBuilder().Build(), opts =>
        {
            opts.DataDirectory = _tempDir;
            opts.Security.AllowStdioUpstreams = true;
            opts.Security.AllowedStdioCommands = [fakeExe];
        });
        await using (var seedSp = seedServices.BuildServiceProvider(validateScopes: true))
        {
            await seedSp.GetRequiredService<IDbFirstSchemaInitializer>().InitializeAsync();
            await using var scope = seedSp.CreateAsyncScope();
            var mediator = scope.ServiceProvider.GetRequiredService<IMediator>();
            var upsert = await mediator.SendAsync(new UpsertUpstreamCommand(
                Slug: "e2e-echo",
                DisplayName: "E2E Echo",
                Url: string.Empty,
                TransportType: MuaraConstants.TransportTypes.Stdio,
                StdioCommand: fakeExe));
            Assert.True(upsert.IsSuccess, upsert.Error?.Message);
        }

        var psi = StdioTestPaths.CreateMuaraServerStdioStartInfo(
            _tempDir,
            new Dictionary<string, string>
            {
                ["Muara__Security__AllowStdioUpstreams"] = "true",
                ["Muara__Security__AllowedStdioCommands__0"] = fakeExe
            },
            "--stdio",
            "--profile",
            MuaraConstants.DefaultProfileSlug);

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start Muara.Server.");
        var stderrTask = process.StandardError.ReadToEndAsync();
        try
        {
            var utf8NoBom = new UTF8Encoding(false);
            using var stdinWriter = new StreamWriter(process.StandardInput.BaseStream, utf8NoBom) { AutoFlush = true, NewLine = "\n" };
            using var stdoutReader = new StreamReader(process.StandardOutput.BaseStream, utf8NoBom);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));

            await stdinWriter.WriteLineAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"tc02-e2e","version":"1.0.0"}}}""");
            var initResp = await ReadResponseForIdAsync(stdoutReader, 1, cts.Token);
            var serverInfo = initResp.GetProperty("result").GetProperty("serverInfo");
            Assert.Equal(MuaraConstants.ProductName, serverInfo.GetProperty("name").GetString());

            await stdinWriter.WriteLineAsync("""{"jsonrpc":"2.0","method":"notifications/initialized"}""");
            await stdinWriter.WriteLineAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""");
            var listResp = await ReadResponseForIdAsync(stdoutReader, 2, cts.Token);
            Assert.Contains(
                listResp.GetProperty("result").GetProperty("tools").EnumerateArray(),
                t => t.GetProperty("name").GetString() == "echo");

            await stdinWriter.WriteLineAsync("""{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"e2e-stdio-ok"}}}""");
            var callResp = await ReadResponseForIdAsync(stdoutReader, 3, cts.Token);
            Assert.Equal(
                "e2e-stdio-ok",
                callResp.GetProperty("result").GetProperty("structuredContent").GetProperty("echoed").GetString());

            // Close stdin to signal clean EOF shutdown.
            stdinWriter.Dispose();
            await process.WaitForExitAsync(cts.Token);
            Assert.Equal(0, process.ExitCode);

            var stderr = await stderrTask;
            Assert.DoesNotContain("OwnerPassphraseHash", stderr, StringComparison.Ordinal);

            // Verify audit attribution in SQLite.
            var checkServices = new ServiceCollection();
            checkServices.AddLogging();
            checkServices.AddMuaraCore(new ConfigurationBuilder().Build(), opts => opts.DataDirectory = _tempDir);
            await using var checkSp = checkServices.BuildServiceProvider(validateScopes: true);
            var dbFactory = checkSp.GetRequiredService<IDbContextFactory<MuaraDbContext>>();
            await using var db = await dbFactory.CreateDbContextAsync();
            var audit = await db.AuditLogs.AsNoTracking().SingleAsync(a => a.ToolName == "echo");
            Assert.Equal(ServerConstants.ActorTypes.StdioLocal, audit.ActorType);
            Assert.Equal(MuaraConstants.TransportTypes.Stdio, audit.TransportType);
            Assert.Equal(ServerConstants.Decisions.Allow, audit.Decision);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
    }

    [Fact]
    public async Task MuaraStdioSubprocess_UnknownProfile_WritesErrorToStderrOnlyAndExitsNonZero()
    {
        var psi = StdioTestPaths.CreateMuaraServerStdioStartInfo(
            _tempDir,
            new Dictionary<string, string>(),
            "--stdio",
            "--profile",
            "missing-profile");

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start Muara.Server.");
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var stdoutTask = process.StandardOutput.ReadToEndAsync(cts.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(cts.Token);
            await process.WaitForExitAsync(cts.Token);

            var stdout = await stdoutTask;
            var stderr = await stderrTask;

            Assert.NotEqual(0, process.ExitCode);
            Assert.Empty(stdout.Trim());
            Assert.Contains("missing-profile", stderr, StringComparison.Ordinal);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
    }

    private static async Task<JsonElement> ReadResponseForIdAsync(
        StreamReader reader,
        int expectedId,
        CancellationToken ct)
    {
        while (true)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            Assert.NotNull(line);
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            // Every non-empty stdout line must be strictly valid JSON-RPC.
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement.Clone();
            Assert.Equal("2.0", root.GetProperty("jsonrpc").GetString());

            if (root.TryGetProperty("id", out var idProp) &&
                idProp.ValueKind == JsonValueKind.Number &&
                idProp.GetInt32() == expectedId)
            {
                return root;
            }
        }
    }
}
