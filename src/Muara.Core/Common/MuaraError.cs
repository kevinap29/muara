namespace Muara.Core.Common;

public sealed record MuaraError(
    string ErrorCode,
    string Message,
    bool Retryable = false,
    IReadOnlyDictionary<string, string[]>? ValidationErrors = null);
