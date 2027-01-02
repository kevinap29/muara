using System.Runtime.InteropServices;
using Muara.Server;
using Muara.Server.Cli;
using Muara.Server.Services;
using Muara.Server.Stdio;

if (CliCommands.IsStdioCommand(args))
{
    if (!CliCommands.TryParseStdioArgs(args, out var profileSlug, out var stdioError))
    {
        Console.Error.WriteLine(stdioError);
        return 1;
    }

    return await StdioGatewayHost.RunAsync(profileSlug).ConfigureAwait(false);
}

// Execute standalone CLI subcommands BEFORE creating the host, SQLite DB, or master key.
var cliExitCode = CliCommands.TryExecute(args);
if (cliExitCode.HasValue)
{
    return cliExitCode.Value;
}

var restartCoordinator = new ServerRestartCoordinator();
using var processShutdownCts = new CancellationTokenSource();
var signalRegistrations = new List<PosixSignalRegistration>(3);

void RegisterShutdownSignal(PosixSignal signal)
{
    try
    {
        signalRegistrations.Add(PosixSignalRegistration.Create(signal, context =>
        {
            // SIGTERM cannot be canceled on Windows, whereas SIGTERM/SIGINT/SIGQUIT can be handled
            // gracefully on Unix and SIGINT/SIGQUIT on Windows so RunServeLoopAsync disposes cleanly.
            if (!OperatingSystem.IsWindows() || signal != PosixSignal.SIGTERM)
            {
                context.Cancel = true;
            }

            restartCoordinator.MarkProcessShuttingDown();
            try
            {
                processShutdownCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Process already unwinding.
            }
        }));
    }
    catch (Exception ex) when (ex is PlatformNotSupportedException or IOException)
    {
        // Ignore signals unsupported by the host OS.
    }
}

RegisterShutdownSignal(PosixSignal.SIGTERM);
RegisterShutdownSignal(PosixSignal.SIGINT);
RegisterShutdownSignal(PosixSignal.SIGQUIT);

try
{
    return await MuaraServerRunner.RunServeLoopAsync(
        args,
        restartCoordinator: restartCoordinator,
        cancellationToken: processShutdownCts.Token).ConfigureAwait(false);
}
finally
{
    foreach (var registration in signalRegistrations)
    {
        registration.Dispose();
    }
}
