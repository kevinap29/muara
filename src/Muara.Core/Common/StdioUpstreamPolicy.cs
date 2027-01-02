using System.Text.Json;

namespace Muara.Core.Common;

public sealed record ValidatedStdioConfig(
    string Command,
    IReadOnlyList<string> Args,
    string? WorkingDir,
    IReadOnlyDictionary<string, string> Env,
    IReadOnlyDictionary<string, string> SecretEnv);

public static class StdioUpstreamPolicy
{
    private const int MaxCommandLength = 1024;
    private const int MaxEnvKeyLength = 256;
    private const int MaxEnvValueLength = 32_768;
    private const int MaxSymlinkResolutionDepth = 8;

    private static readonly StringComparison PathComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private static readonly StringComparer EnvKeyComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private static readonly HashSet<string> BlockedCommandNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd",
        "conhost",
        "powershell",
        "pwsh",
        "wsl",
        "sh",
        "bash",
        "dash",
        "zsh",
        "ash",
        "csh",
        "tcsh",
        "ksh",
        "fish",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "forfiles",
        "pcalua",
        "wt"
    };

    private static readonly HashSet<string> BareExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe",
        ".com"
    };

    private static readonly HashSet<string> BlockedEnvVarNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "DOTNET_STARTUP_HOOKS",
        "DOTNET_ADDITIONAL_DEPS",
        "IFS"
    };

    public static bool IsReservedMuaraEnvironmentVariable(string key) =>
        key.StartsWith("Muara__", StringComparison.OrdinalIgnoreCase) ||
        key.StartsWith("Muara:", StringComparison.OrdinalIgnoreCase);

    public static bool IsBlockedEnvironmentVariableName(string key) =>
        BlockedEnvVarNames.Contains(key) || IsReservedMuaraEnvironmentVariable(key);

    public static Result<ValidatedStdioConfig> Validate(
        SecurityOptions security,
        string? command,
        IReadOnlyList<string>? args,
        string? workingDir,
        IReadOnlyDictionary<string, string>? env,
        IReadOnlyDictionary<string, string>? secretEnv,
        bool requireWorkingDirExists)
    {
        ArgumentNullException.ThrowIfNull(security);

        if (!security.AllowStdioUpstreams)
        {
            return Result<ValidatedStdioConfig>.Failure(
                MuaraConstants.ErrorCodes.StdioDisabled,
                "Stdio upstreams are disabled. Enable Muara__Security__AllowStdioUpstreams to allow them.");
        }

        var commandResult = ValidateCommand(command, security.AllowedStdioCommands);
        if (commandResult.IsFailure)
        {
            return Result<ValidatedStdioConfig>.Failure(commandResult.Error!);
        }

        var argsResult = ValidateArgs(args);
        if (argsResult.IsFailure)
        {
            return Result<ValidatedStdioConfig>.Failure(argsResult.Error!);
        }

        var workingDirResult = ValidateWorkingDirectory(
            workingDir,
            security.AllowedStdioWorkingDirs,
            requireWorkingDirExists);
        if (workingDirResult.IsFailure)
        {
            return Result<ValidatedStdioConfig>.Failure(workingDirResult.Error!);
        }

        var envResult = ValidateEnvDictionary(env, "StdioEnv");
        if (envResult.IsFailure)
        {
            return Result<ValidatedStdioConfig>.Failure(envResult.Error!);
        }

        var secretEnvResult = ValidateEnvDictionary(secretEnv, "StdioSecretEnv");
        if (secretEnvResult.IsFailure)
        {
            return Result<ValidatedStdioConfig>.Failure(secretEnvResult.Error!);
        }

        var plainKeys = new HashSet<string>(envResult.Value!.Keys, EnvKeyComparer);
        foreach (var secretKey in secretEnvResult.Value!.Keys)
        {
            if (plainKeys.Contains(secretKey))
            {
                return Result<ValidatedStdioConfig>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "StdioEnv and StdioSecretEnv must not define overlapping environment variable names.");
            }
        }

        if (envResult.Value.Count + secretEnvResult.Value.Count > MuaraConstants.MaxStdioEnvVars)
        {
            return Result<ValidatedStdioConfig>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Total environment variables cannot exceed {MuaraConstants.MaxStdioEnvVars}.");
        }

        return Result<ValidatedStdioConfig>.Success(new ValidatedStdioConfig(
            commandResult.Value!,
            argsResult.Value!,
            workingDirResult.Value,
            envResult.Value,
            secretEnvResult.Value));
    }

    public static Result<string> ValidateCommand(string? command, IReadOnlyList<string>? allowedCommands)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.StdioCommandBlocked,
                "Stdio command is required.");
        }

        var trimmed = command.Trim();
        if (trimmed.Length > MaxCommandLength || ContainsControlChars(trimmed))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.StdioCommandBlocked,
                "Stdio command contains invalid characters or exceeds maximum length.");
        }

        if (IsBlockedCommandName(trimmed))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.StdioCommandBlocked,
                "Shell interpreters and blocked system utilities cannot be used as stdio commands.");
        }

        if (Path.IsPathFullyQualified(trimmed))
        {
            try
            {
                var fullCommandPath = Path.GetFullPath(trimmed);
                if (IsBlockedCommandName(fullCommandPath))
                {
                    return Result<string>.Failure(
                        MuaraConstants.ErrorCodes.StdioCommandBlocked,
                        "Shell interpreters and blocked system utilities cannot be used as stdio commands.");
                }

                if (File.Exists(fullCommandPath))
                {
                    var resolved = File.ResolveLinkTarget(fullCommandPath, returnFinalTarget: true);
                    if (resolved is not null && IsBlockedCommandName(resolved.FullName))
                    {
                        return Result<string>.Failure(
                            MuaraConstants.ErrorCodes.StdioCommandBlocked,
                            "Stdio command resolves to a blocked shell interpreter or system utility.");
                    }
                }
            }
            catch (Exception ex) when (ex is ArgumentException or PathTooLongException or NotSupportedException or IOException or UnauthorizedAccessException)
            {
                return Result<string>.Failure(
                    MuaraConstants.ErrorCodes.StdioCommandBlocked,
                    "Stdio command path is invalid or inaccessible.");
            }
        }
        else if (!ContainsPathSeparator(trimmed) && !Path.IsPathRooted(trimmed))
        {
            if (ResolvesToBlockedSymlinkOnPath(trimmed))
            {
                return Result<string>.Failure(
                    MuaraConstants.ErrorCodes.StdioCommandBlocked,
                    "Stdio command resolves to a blocked shell interpreter or system utility.");
            }
        }

        if (allowedCommands is null || allowedCommands.Count == 0)
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.StdioCommandBlocked,
                "No stdio commands are allowlisted. Configure Muara__Security__AllowedStdioCommands to opt in.");
        }

        if (!MatchesAllowedCommand(trimmed, allowedCommands))
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.StdioCommandBlocked,
                "Stdio command is not permitted by Muara__Security__AllowedStdioCommands.");
        }

        return Result<string>.Success(trimmed);
    }

    public static Result<IReadOnlyList<string>> ValidateArgs(IReadOnlyList<string>? args)
    {
        if (args is null || args.Count == 0)
        {
            return Result<IReadOnlyList<string>>.Success([]);
        }

        if (args.Count > MuaraConstants.MaxStdioArgs)
        {
            return Result<IReadOnlyList<string>>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"Stdio arguments cannot exceed {MuaraConstants.MaxStdioArgs} entries.");
        }

        var validated = new List<string>(args.Count);
        foreach (var arg in args)
        {
            if (arg is null)
            {
                return Result<IReadOnlyList<string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "Stdio argument entries cannot be null.");
            }

            if (arg.Length > MuaraConstants.MaxStdioArgLength)
            {
                return Result<IReadOnlyList<string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    $"Each stdio argument cannot exceed {MuaraConstants.MaxStdioArgLength} characters.");
            }

            if (arg.Contains('\0'))
            {
                return Result<IReadOnlyList<string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    "Stdio arguments cannot contain null characters.");
            }

            validated.Add(arg);
        }

        return Result<IReadOnlyList<string>>.Success(validated);
    }

    public static Result<string?> ValidateWorkingDirectory(
        string? workingDir,
        IReadOnlyList<string>? allowedWorkingDirs,
        bool requireExists)
    {
        if (string.IsNullOrWhiteSpace(workingDir))
        {
            return Result<string?>.Success(null);
        }

        if (ContainsControlChars(workingDir))
        {
            return Result<string?>.Failure(
                MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
                "Stdio working directory contains invalid control characters.");
        }

        var trimmed = workingDir.Trim();
        if (ContainsParentTraversalSegment(trimmed))
        {
            return Result<string?>.Failure(
                MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
                "Stdio working directory must not contain '..' traversal segments.");
        }

        if (!Path.IsPathFullyQualified(trimmed))
        {
            return Result<string?>.Failure(
                MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
                "Stdio working directory must be an absolute path.");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException or PathTooLongException or NotSupportedException)
        {
            return Result<string?>.Failure(
                MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
                "Stdio working directory path is invalid.");
        }

        if (!TryResolveDirectoryPathWithLinks(fullPath, out var resolvedPath))
        {
            return Result<string?>.Failure(
                MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
                "Stdio working directory contains a broken or unreadable symbolic link.");
        }

        if (allowedWorkingDirs is null || allowedWorkingDirs.Count == 0)
        {
            return Result<string?>.Failure(
                MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
                "No stdio working directories are allowlisted. Configure Muara__Security__AllowedStdioWorkingDirs to permit a working directory.");
        }

        var matchedRoot = false;
        foreach (var rawRoot in allowedWorkingDirs)
        {
            if (string.IsNullOrWhiteSpace(rawRoot))
            {
                continue;
            }

            string rootFull;
            try
            {
                var rootTrimmed = rawRoot.Trim();
                if (!Path.IsPathFullyQualified(rootTrimmed))
                {
                    continue;
                }

                rootFull = Path.GetFullPath(rootTrimmed);
            }
            catch (Exception ex) when (ex is ArgumentException or PathTooLongException or NotSupportedException)
            {
                continue;
            }

            if (!TryResolveDirectoryPathWithLinks(rootFull, out var rootResolved))
            {
                continue;
            }

            if (IsPathWithinRoot(fullPath, rootFull) && IsPathWithinRoot(resolvedPath, rootResolved))
            {
                matchedRoot = true;
                break;
            }
        }

        if (!matchedRoot)
        {
            return Result<string?>.Failure(
                MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
                "Stdio working directory is outside Muara__Security__AllowedStdioWorkingDirs.");
        }

        if (requireExists && !Directory.Exists(resolvedPath))
        {
            return Result<string?>.Failure(
                MuaraConstants.ErrorCodes.InvalidWorkingDirectory,
                "Stdio working directory does not exist.");
        }

        return Result<string?>.Success(resolvedPath);
    }

    public static Result<IReadOnlyDictionary<string, string>> ValidateEnvDictionary(
        IReadOnlyDictionary<string, string>? env,
        string label)
    {
        if (env is null || env.Count == 0)
        {
            return Result<IReadOnlyDictionary<string, string>>.Success(
                new Dictionary<string, string>(StringComparer.Ordinal));
        }

        if (env.Count > MuaraConstants.MaxStdioEnvVars)
        {
            return Result<IReadOnlyDictionary<string, string>>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                $"{label} cannot exceed {MuaraConstants.MaxStdioEnvVars} entries.");
        }

        var validated = new Dictionary<string, string>(env.Count, StringComparer.Ordinal);
        var seen = new HashSet<string>(EnvKeyComparer);

        foreach (var (key, value) in env)
        {
            if (string.IsNullOrWhiteSpace(key) || key.Length > MaxEnvKeyLength)
            {
                return Result<IReadOnlyDictionary<string, string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    $"{label} contains an empty or overly long variable name.");
            }

            if (key.Any(c => c == '=' || char.IsControl(c) || char.IsWhiteSpace(c)))
            {
                return Result<IReadOnlyDictionary<string, string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    $"{label} contains an invalid environment variable name.");
            }

            if (IsBlockedEnvironmentVariableName(key))
            {
                return Result<IReadOnlyDictionary<string, string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    $"{label} must not override reserved or dangerous environment variables.");
            }

            if (!seen.Add(key))
            {
                return Result<IReadOnlyDictionary<string, string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    $"{label} contains duplicate environment variable names.");
            }

            if (value is null || value.Length > MaxEnvValueLength || value.Contains('\0'))
            {
                return Result<IReadOnlyDictionary<string, string>>.Failure(
                    MuaraConstants.ErrorCodes.ValidationFailed,
                    $"{label} contains an invalid environment variable value.");
            }

            validated[key] = value;
        }

        return Result<IReadOnlyDictionary<string, string>>.Success(validated);
    }

    private static bool MatchesAllowedCommand(string command, IReadOnlyList<string> allowedCommands)
    {
        var commandHasSeparator = ContainsPathSeparator(command);
        var commandIsFullyQualified = Path.IsPathFullyQualified(command);
        var commandIsRooted = Path.IsPathRooted(command);

        string? canonicalCommand = null;
        if (commandIsFullyQualified)
        {
            try
            {
                canonicalCommand = Path.GetFullPath(command);
            }
            catch (Exception ex) when (ex is ArgumentException or PathTooLongException or NotSupportedException)
            {
                return false;
            }
        }

        foreach (var rawEntry in allowedCommands)
        {
            if (string.IsNullOrWhiteSpace(rawEntry))
            {
                continue;
            }

            var entry = rawEntry.Trim();
            if (IsBlockedCommandName(entry))
            {
                continue;
            }

            if (Path.IsPathFullyQualified(entry))
            {
                if (!commandIsFullyQualified || canonicalCommand is null)
                {
                    continue;
                }

                string canonicalEntry;
                try
                {
                    canonicalEntry = Path.GetFullPath(entry);
                }
                catch (Exception ex) when (ex is ArgumentException or PathTooLongException or NotSupportedException)
                {
                    continue;
                }

                if (string.Equals(canonicalCommand, canonicalEntry, PathComparison))
                {
                    return true;
                }

                continue;
            }

            // Reject relative paths like ./evil or sub/node and rooted paths unless the exact full path is allowlisted.
            if (ContainsPathSeparator(entry) || commandHasSeparator || commandIsRooted)
            {
                continue;
            }

            var commandFileName = Path.GetFileName(command);
            if (string.Equals(commandFileName, entry, PathComparison))
            {
                return true;
            }

            if (!Path.HasExtension(entry))
            {
                var ext = Path.GetExtension(commandFileName);
                if (string.IsNullOrEmpty(ext) || BareExecutableExtensions.Contains(ext))
                {
                    var commandBaseName = Path.GetFileNameWithoutExtension(commandFileName);
                    if (string.Equals(commandBaseName, entry, PathComparison))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static bool ResolvesToBlockedSymlinkOnPath(string bareCommand)
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv))
        {
            return false;
        }

        IReadOnlyList<string> extensions;
        if (OperatingSystem.IsWindows() && !Path.HasExtension(bareCommand))
        {
            var pathExt = Environment.GetEnvironmentVariable("PATHEXT");
            var parsed = string.IsNullOrWhiteSpace(pathExt)
                ? [".EXE", ".COM", ".BAT", ".CMD"]
                : pathExt.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            extensions = [string.Empty, .. parsed];
        }
        else
        {
            extensions = [string.Empty];
        }

        foreach (var rawDir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            foreach (var ext in extensions)
            {
                try
                {
                    var candidate = Path.Combine(rawDir, bareCommand + ext);
                    if (!File.Exists(candidate))
                    {
                        continue;
                    }

                    var resolved = File.ResolveLinkTarget(candidate, returnFinalTarget: true);
                    if (resolved is not null && IsBlockedCommandName(resolved.FullName))
                    {
                        return true;
                    }
                }
                catch (Exception ex) when (ex is ArgumentException or PathTooLongException or NotSupportedException or IOException or UnauthorizedAccessException)
                {
                    // Best-effort PATH symlink check; ignore unreadable or malformed PATH entries.
                }
            }
        }

        return false;
    }

    private static bool IsBlockedCommandName(string commandPath)
    {
        var fileName = GetFileNameCrossPlatform(commandPath);
        if (string.IsNullOrEmpty(fileName))
        {
            return false;
        }

        // Strip NTFS Alternate Data Streams (e.g. "cmd.exe:stream") and trailing dots/spaces.
        var colonIdx = fileName.IndexOf(':');
        var normalized = (colonIdx >= 0 ? fileName[..colonIdx] : fileName).TrimEnd('.', ' ');
        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        // Check full name, iteratively peeled dot-extensions, and the first stem (blocks "cmd.exe.", "powershell.exe.com").
        var current = normalized;
        while (!string.IsNullOrEmpty(current))
        {
            if (BlockedCommandNames.Contains(current))
            {
                return true;
            }

            var next = Path.GetFileNameWithoutExtension(current).TrimEnd('.', ' ');
            if (string.Equals(next, current, StringComparison.Ordinal))
            {
                break;
            }

            current = next;
        }

        var firstDot = normalized.IndexOf('.');
        if (firstDot > 0 && BlockedCommandNames.Contains(normalized[..firstDot]))
        {
            return true;
        }

        return false;
    }

    private static string GetFileNameCrossPlatform(string path)
    {
        var lastSep = path.LastIndexOfAny(['/', '\\']);
        return lastSep >= 0 ? path[(lastSep + 1)..] : path;
    }

    private static bool ContainsPathSeparator(string value) =>
        value.IndexOfAny(['/', '\\']) >= 0;

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsControl(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsParentTraversalSegment(string path)
    {
        var segments = path.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var segment in segments)
        {
            if (string.Equals(segment, "..", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryResolveDirectoryPathWithLinks(string fullPath, out string resolvedPath)
    {
        resolvedPath = fullPath;
        var currentPath = fullPath;

        for (var depth = 0; depth < MaxSymlinkResolutionDepth; depth++)
        {
            var trailing = new Stack<string>();
            var probe = currentPath;
            var rewritten = false;

            while (!string.IsNullOrEmpty(probe))
            {
                try
                {
                    var dirInfo = new DirectoryInfo(probe);
                    if (dirInfo.LinkTarget is not null)
                    {
                        var target = Directory.ResolveLinkTarget(probe, returnFinalTarget: true);
                        if (target is null || !target.Exists)
                        {
                            return false;
                        }

                        var combined = target.FullName;
                        while (trailing.Count > 0)
                        {
                            combined = Path.Combine(combined, trailing.Pop());
                        }

                        currentPath = Path.GetFullPath(combined);
                        rewritten = true;
                        break;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
                {
                    return false;
                }

                var parent = Path.GetDirectoryName(probe);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, probe, PathComparison))
                {
                    break;
                }

                var leaf = Path.GetFileName(probe);
                if (!string.IsNullOrEmpty(leaf))
                {
                    trailing.Push(leaf);
                }

                probe = parent;
            }

            if (!rewritten)
            {
                resolvedPath = currentPath;
                return true;
            }
        }

        return false;
    }

    private static bool IsPathWithinRoot(string candidate, string root)
    {
        var normalizedRoot = TrimTrailingSeparatorsExceptRoot(root);
        var normalizedCandidate = TrimTrailingSeparatorsExceptRoot(candidate);

        if (string.Equals(normalizedCandidate, normalizedRoot, PathComparison))
        {
            return true;
        }

        var rootPrefix = normalizedRoot.EndsWith(Path.DirectorySeparatorChar) ||
                         normalizedRoot.EndsWith(Path.AltDirectorySeparatorChar)
            ? normalizedRoot
            : normalizedRoot + Path.DirectorySeparatorChar;

        return normalizedCandidate.StartsWith(rootPrefix, PathComparison);
    }

    private static string TrimTrailingSeparatorsExceptRoot(string path)
    {
        var pathRoot = Path.GetPathRoot(path);
        var trimmed = path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.IsNullOrEmpty(trimmed) ||
            (!string.IsNullOrEmpty(pathRoot) && trimmed.Length < pathRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Length))
        {
            return pathRoot ?? path;
        }

        if (!string.IsNullOrEmpty(pathRoot) &&
            string.Equals(trimmed + Path.DirectorySeparatorChar, pathRoot, PathComparison))
        {
            return pathRoot;
        }

        return trimmed;
    }
}

internal static class UpstreamJsonHelper
{
    public static string? SerializeArgs(IReadOnlyList<string>? args) =>
        args is null || args.Count == 0 ? null : JsonSerializer.Serialize(args);

    public static string? SerializeCanonicalMap(IReadOnlyDictionary<string, string>? map)
    {
        if (map is null || map.Count == 0)
        {
            return null;
        }

        var sorted = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (key, value) in map)
        {
            sorted[key] = value;
        }

        return JsonSerializer.Serialize(sorted);
    }

    public static bool TryDeserializeArgs(string? json, out IReadOnlyList<string>? args)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            args = null;
            return true;
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<List<string>>(json);
            if (parsed is null)
            {
                args = null;
                return false;
            }

            args = parsed.Count == 0 ? null : parsed;
            return true;
        }
        catch (JsonException)
        {
            args = null;
            return false;
        }
    }

    public static bool TryDeserializeMap(string? json, out IReadOnlyDictionary<string, string>? map)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            map = null;
            return true;
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            if (parsed is null)
            {
                map = null;
                return false;
            }

            map = parsed.Count == 0 ? null : parsed;
            return true;
        }
        catch (JsonException)
        {
            map = null;
            return false;
        }
    }
}
