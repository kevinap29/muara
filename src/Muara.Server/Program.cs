using Muara.Server;
using Muara.Server.Cli;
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

return await MuaraServerRunner.RunServeLoopAsync(args).ConfigureAwait(false);
