namespace Muara.Core.Common;

public interface IMuaraResult
{
    bool IsSuccess { get; }
    bool IsFailure { get; }
    MuaraError? Error { get; }
}

public interface IMuaraResultFactory<out TSelf>
{
    static abstract TSelf CreateFailure(MuaraError error);
}

public sealed class Result : IMuaraResult, IMuaraResultFactory<Result>
{
    private Result(bool isSuccess, MuaraError? error)
    {
        IsSuccess = isSuccess;
        Error = error;
    }

    public bool IsSuccess { get; }
    public bool IsFailure => !IsSuccess;
    public MuaraError? Error { get; }

    public static Result Success() => new(true, null);

    public static Result Failure(MuaraError error) => new(false, error);

    public static Result Failure(
        string errorCode,
        string message,
        bool retryable = false,
        IReadOnlyDictionary<string, string[]>? validationErrors = null) =>
        new(false, new MuaraError(errorCode, message, retryable, validationErrors));

    public static Result CreateFailure(MuaraError error) => Failure(error);
}

public sealed class Result<T> : IMuaraResult, IMuaraResultFactory<Result<T>>
{
    private Result(bool isSuccess, T? value, MuaraError? error)
    {
        IsSuccess = isSuccess;
        Value = value;
        Error = error;
    }

    public bool IsSuccess { get; }
    public bool IsFailure => !IsSuccess;
    public T? Value { get; }
    public MuaraError? Error { get; }

    public static Result<T> Success(T value) => new(true, value, null);

    public static Result<T> Failure(MuaraError error) => new(false, default, error);

    public static Result<T> Failure(
        string errorCode,
        string message,
        bool retryable = false,
        IReadOnlyDictionary<string, string[]>? validationErrors = null) =>
        new(false, default, new MuaraError(errorCode, message, retryable, validationErrors));

    public static Result<T> CreateFailure(MuaraError error) => Failure(error);
}
