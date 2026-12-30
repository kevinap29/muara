using System.Collections.Concurrent;
using System.Reflection;
using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using Muara.Core.Common;

namespace Muara.Core.Mediator;

public interface IRequest<out TResponse>
{
}

public interface IRequestHandler<in TRequest, TResponse>
    where TRequest : IRequest<TResponse>
{
    Task<TResponse> HandleAsync(TRequest request, CancellationToken ct = default);
}

public delegate Task<TResponse> RequestHandlerDelegate<TResponse>();

public interface IPipelineBehavior<in TRequest, TResponse>
    where TRequest : IRequest<TResponse>
{
    Task<TResponse> HandleAsync(
        TRequest request,
        RequestHandlerDelegate<TResponse> next,
        CancellationToken ct = default);
}

public interface IMediator
{
    Task<TResponse> SendAsync<TResponse>(IRequest<TResponse> request, CancellationToken ct = default);
}

public sealed class MuaraMediator(IServiceProvider serviceProvider) : IMediator
{
    private static readonly ConcurrentDictionary<(Type RequestType, Type ResponseType), object> WrapperCache = new();

    public Task<TResponse> SendAsync<TResponse>(IRequest<TResponse> request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var key = (request.GetType(), typeof(TResponse));
        var wrapper = (RequestHandlerWrapper<TResponse>)WrapperCache.GetOrAdd(
            key,
            static k =>
            {
                var wrapperType = typeof(RequestHandlerWrapperImpl<,>).MakeGenericType(k.RequestType, k.ResponseType);
                return Activator.CreateInstance(wrapperType)!;
            });

        return wrapper.HandleAsync(request, serviceProvider, ct);
    }

    private abstract class RequestHandlerWrapper<TResponse>
    {
        public abstract Task<TResponse> HandleAsync(
            IRequest<TResponse> request,
            IServiceProvider sp,
            CancellationToken ct);
    }

    private sealed class RequestHandlerWrapperImpl<TRequest, TResponse> : RequestHandlerWrapper<TResponse>
        where TRequest : IRequest<TResponse>
    {
        public override Task<TResponse> HandleAsync(
            IRequest<TResponse> request,
            IServiceProvider sp,
            CancellationToken ct)
        {
            var typedRequest = (TRequest)request;
            var handler = sp.GetRequiredService<IRequestHandler<TRequest, TResponse>>();
            var behaviors = sp.GetServices<IPipelineBehavior<TRequest, TResponse>>().ToList();

            RequestHandlerDelegate<TResponse> pipeline = () => handler.HandleAsync(typedRequest, ct);

            for (var i = behaviors.Count - 1; i >= 0; i--)
            {
                var behavior = behaviors[i];
                var next = pipeline;
                pipeline = () => behavior.HandleAsync(typedRequest, next, ct);
            }

            return pipeline();
        }
    }
}

public sealed class ValidationBehavior<TRequest, TResponse>(
    IEnumerable<IValidator<TRequest>> validators) : IPipelineBehavior<TRequest, TResponse>
    where TRequest : IRequest<TResponse>
{
    private static readonly Func<MuaraError, TResponse>? FailureFactory = BuildFailureFactory();

    public async Task<TResponse> HandleAsync(
        TRequest request,
        RequestHandlerDelegate<TResponse> next,
        CancellationToken ct = default)
    {
        var validatorList = validators as IList<IValidator<TRequest>> ?? validators.ToList();
        if (validatorList.Count == 0)
        {
            return await next().ConfigureAwait(false);
        }

        var context = new ValidationContext<TRequest>(request);
        var failures = new List<FluentValidation.Results.ValidationFailure>();
        foreach (var validator in validatorList)
        {
            var validationResult = await validator.ValidateAsync(context, ct).ConfigureAwait(false);
            if (!validationResult.IsValid)
            {
                failures.AddRange(validationResult.Errors);
            }
        }

        if (failures.Count == 0)
        {
            return await next().ConfigureAwait(false);
        }

        var grouped = failures
            .GroupBy(f => string.IsNullOrEmpty(f.PropertyName) ? "request" : f.PropertyName)
            .ToDictionary(
                g => g.Key,
                g => g.Select(f => f.ErrorMessage).Distinct().ToArray());

        var error = new MuaraError(
            MuaraConstants.ErrorCodes.ValidationFailed,
            "One or more validation errors occurred.",
            Retryable: false,
            ValidationErrors: grouped);

        if (FailureFactory is not null)
        {
            return FailureFactory(error);
        }

        throw new ValidationException(failures);
    }

    private static Func<MuaraError, TResponse>? BuildFailureFactory()
    {
        var factoryInterface = typeof(IMuaraResultFactory<>).MakeGenericType(typeof(TResponse));
        if (!factoryInterface.IsAssignableFrom(typeof(TResponse)))
        {
            return null;
        }

        var method = typeof(TResponse).GetMethod(
            nameof(IMuaraResultFactory<Result>.CreateFailure),
            BindingFlags.Public | BindingFlags.Static,
            [typeof(MuaraError)]);

        return method is null
            ? null
            : error => (TResponse)method.Invoke(null, [error])!;
    }
}
