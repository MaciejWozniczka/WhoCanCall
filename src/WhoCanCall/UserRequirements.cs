using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall;

/// <summary>
/// The application's requirements that depend only on the user, as the author of the test declared.
/// Their handlers are the only application code that runs while the matrix is built.
/// </summary>
internal sealed class UserRequirements(IServiceProvider services, IReadOnlyCollection<Type> types)
{
    /// <summary>Matches like <see cref="AuthorizationHandler{TRequirement}"/>: subclasses and interfaces count.</summary>
    public bool Contains(IAuthorizationRequirement requirement) =>
        types.Any(type => type.IsInstanceOfType(requirement));

    /// <summary>Runs the handlers the way a request does: in a scope of its own, with the endpoint as a resource.</summary>
    /// <returns>Whether all the requirements are met, or the reasons why this cannot be said.</returns>
    public async Task<(bool AreMet, IReadOnlyList<string> UnknownReasons)> EvaluateAsync(
        IReadOnlyList<IAuthorizationRequirement> requirements, ClaimsPrincipal user, Endpoint endpoint)
    {
        await using var scope = services.CreateAsyncScope();
        var httpContext = new EvaluationHttpContext(user.Clone(), scope.ServiceProvider, endpoint);
        if (scope.ServiceProvider.GetService<IHttpContextAccessor>() is { } accessor)
        {
            // Flows only to the code called from here, like in a request.
            accessor.HttpContext = httpContext;
        }

        var context = new AuthorizationHandlerContext(requirements, httpContext.User, httpContext);
        var handlers = FindHandlers(scope.ServiceProvider, requirements).ToList();
        var reasons = new List<string>();
        if (httpContext.IsRequestUsed)
        {
            reasons.Add("a handler's constructor reads the request");
        }

        foreach (var (name, handler) in handlers)
        {
            httpContext.IsRequestUsed = false;
            try
            {
                await handler.HandleAsync(context);
            }
            catch (Exception exception)
            {
                // Application code can throw anything. One broken handler must not block the whole matrix.
                reasons.Add($"{name} throws {exception.GetType().Name}");
                continue;
            }

            if (httpContext.IsRequestUsed)
            {
                reasons.Add($"{name} reads the request");
            }
        }

        return (context.HasSucceeded, reasons);
    }

    private static IEnumerable<(string Name, IAuthorizationHandler Handler)> FindHandlers(
        IServiceProvider services, IReadOnlyList<IAuthorizationRequirement> requirements)
    {
        // A requirement can be its own handler. In a request, PassThroughAuthorizationHandler calls it.
        var own = requirements
            .OfType<IAuthorizationHandler>()
            .Select(handler => (RequirementName.Of((IAuthorizationRequirement)handler), handler));
        var registered = services.GetServices<IAuthorizationHandler>()
            .Where(handler => CustomHandlers.FindRequirementType(handler.GetType()) is { } type
                && requirements.Any(type.IsInstanceOfType))
            .Select(handler => (handler.GetType().Name, handler));
        return own.Concat(registered);
    }
}
