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
          muara [serve]           Start the dual-port gateway (default command)
          muara hash-passphrase   Generate a PBKDF2-SHA256 OwnerPassphraseHash from prompt or stdin
          muara --version | -v    Print version and exit
          muara --help | -h       Show this help text
        """;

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
