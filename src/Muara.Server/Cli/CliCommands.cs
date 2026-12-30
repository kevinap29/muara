using System.Text;
using Muara.Core.Common;

namespace Muara.Server.Cli;

/// <summary>
/// Handles CLI subcommands that execute and exit before initializing SQLite or master keys.
/// Returns <c>null</c> when execution should continue to the dual-port server host.
/// </summary>
public static class CliCommands
{
    public const string UsageText =
        """
        Muara — self-hosted gateway with OAuth 2.1, dual-port isolation, and virtual profiles.

        Usage:
          muara [serve]                     Start the dual-port gateway (default command)
          muara --stdio [--profile <slug>]  Start the gateway in local stdio MCP mode
          muara hash-passphrase             Generate a PBKDF2-SHA256 OwnerPassphraseHash from prompt or stdin
          muara --version | -v              Print version and exit
          muara --help | -h                 Show this help text
        """;

    public static bool IsStdioCommand(string[] args) =>
        args.Length > 0 && string.Equals(args[0].Trim(), "--stdio", StringComparison.OrdinalIgnoreCase);

    public static bool TryParseStdioArgs(string[] args, out string profileSlug, out string? errorMessage)
    {
        profileSlug = MuaraConstants.DefaultProfileSlug;
        errorMessage = null;

        if (!IsStdioCommand(args))
        {
            errorMessage = "Expected '--stdio' command.";
            return false;
        }

        var profileSpecified = false;
        for (var i = 1; i < args.Length; i++)
        {
            var token = args[i];
            if (string.Equals(token, "--profile", StringComparison.OrdinalIgnoreCase))
            {
                if (profileSpecified)
                {
                    errorMessage = "Duplicate '--profile' argument.";
                    return false;
                }

                if (i + 1 >= args.Length)
                {
                    errorMessage = "Missing value for '--profile'.";
                    return false;
                }

                profileSlug = args[++i];
                profileSpecified = true;
            }
            else if (token.StartsWith("--profile=", StringComparison.OrdinalIgnoreCase))
            {
                if (profileSpecified)
                {
                    errorMessage = "Duplicate '--profile' argument.";
                    return false;
                }

                profileSlug = token["--profile=".Length..];
                profileSpecified = true;
            }
            else
            {
                errorMessage = $"Unknown argument for '--stdio': {token}";
                return false;
            }

            if (!ServerConstants.IsSafeProfileSlug(profileSlug) || ServerConstants.IsReservedProfileSlug(profileSlug))
            {
                errorMessage = "Invalid profile slug. Expected 1-64 lowercase alphanumeric characters, '-' or '_'.";
                return false;
            }
        }

        return true;
    }

    public static int? TryExecute(string[] args) =>
        TryExecute(
            args,
            Console.In,
            Console.Out,
            Console.Error,
            isInputRedirected: Console.IsInputRedirected,
            readMaskedLine: ReadMaskedLine);

    public static int? TryExecute(
        string[] args,
        TextReader input,
        TextWriter output,
        TextWriter error,
        bool isInputRedirected,
        Func<TextWriter, string?>? readMaskedLine = null)
    {
        if (args.Length == 0)
        {
            return null;
        }

        var command = args[0].Trim();
        if (string.Equals(command, "serve", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (string.Equals(command, "--stdio", StringComparison.OrdinalIgnoreCase))
        {
            if (!TryParseStdioArgs(args, out _, out var stdioError))
            {
                error.WriteLine(stdioError);
                return 1;
            }

            return null;
        }

        if (string.Equals(command, "--version", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(command, "-v", StringComparison.OrdinalIgnoreCase))
        {
            output.WriteLine($"{MuaraConstants.ProductName} {MuaraVersion.Current}");
            return 0;
        }

        if (string.Equals(command, "--help", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(command, "-h", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(command, "help", StringComparison.OrdinalIgnoreCase))
        {
            output.WriteLine(UsageText);
            return 0;
        }

        if (string.Equals(command, "hash-passphrase", StringComparison.OrdinalIgnoreCase))
        {
            return ExecuteHashPassphrase(input, output, error, isInputRedirected, readMaskedLine ?? ReadMaskedLine);
        }

        error.WriteLine($"Unknown command: {command}");
        error.WriteLine();
        error.WriteLine(UsageText);
        return 1;
    }

    private static int ExecuteHashPassphrase(
        TextReader input,
        TextWriter output,
        TextWriter error,
        bool isInputRedirected,
        Func<TextWriter, string?> readMaskedLine)
    {
        string? passphrase;
        if (isInputRedirected)
        {
            var raw = input.ReadToEnd();
            passphrase = raw.TrimEnd('\r', '\n');
        }
        else
        {
            error.Write($"Enter passphrase (minimum {PassphraseHasher.MinPassphraseLength} chars): ");
            error.Flush();
            passphrase = readMaskedLine(error);
            if (passphrase is null)
            {
                error.WriteLine("Cancelled.");
                return 1;
            }
        }

        if (string.IsNullOrEmpty(passphrase) || passphrase.Length < PassphraseHasher.MinPassphraseLength)
        {
            error.WriteLine($"Passphrase must be at least {PassphraseHasher.MinPassphraseLength} characters long.");
            return 1;
        }

        if (passphrase.Length > PassphraseHasher.MaxPassphraseLength)
        {
            error.WriteLine($"Passphrase must not exceed {PassphraseHasher.MaxPassphraseLength} characters.");
            return 1;
        }

        var encoded = PassphraseHasher.Hash(passphrase);
        output.WriteLine(encoded);
        return 0;
    }

    private static string? ReadMaskedLine(TextWriter promptWriter)
    {
        var buffer = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                promptWriter.WriteLine();
                return buffer.ToString();
            }

            if (key.Key == ConsoleKey.C && key.Modifiers.HasFlag(ConsoleModifiers.Control))
            {
                promptWriter.WriteLine();
                return null;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0)
                {
                    buffer.Length--;
                }

                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                buffer.Append(key.KeyChar);
            }
        }
    }
}
