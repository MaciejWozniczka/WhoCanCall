using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;

namespace WhoCanCall;

/// <summary>
/// Handlers registered by the application. An <see cref="AuthorizationHandler{TRequirement}"/> affects only
/// requirements of its type. Any other handler is called for every policy and can change every result.
/// </summary>
internal sealed class CustomHandlers
{
    private readonly List<(string Name, Type RequirementType)> _typed = [];
    private readonly List<string> _universal = [];

    public CustomHandlers(IEnumerable<IAuthorizationHandler> handlers)
    {
        foreach (var type in handlers.Select(handler => handler.GetType()))
        {
            if (type == typeof(PassThroughAuthorizationHandler))
            {
                continue;
            }

            if (FindRequirementType(type) is { } requirementType)
            {
                _typed.Add((type.Name, requirementType));
                continue;
            }

            _universal.Add(type.Name);
        }
    }

    public IReadOnlyList<string> Universal => _universal;

    public bool Handles(IAuthorizationRequirement requirement) => NamesFor(requirement).Any();

    public IEnumerable<string> NamesFor(IAuthorizationRequirement requirement) =>
        _typed.Where(handler => handler.RequirementType.IsInstanceOfType(requirement)).Select(handler => handler.Name);

    /// <summary>Returns null unless the call goes through the type check in the framework's base class.</summary>
    private static Type? FindRequirementType(Type handler)
    {
        var entryPoint = handler.GetInterfaceMap(typeof(IAuthorizationHandler)).TargetMethods[0].DeclaringType;
        if (entryPoint is not { IsGenericType: true })
        {
            return null;
        }

        var definition = entryPoint.GetGenericTypeDefinition();
        return definition == typeof(AuthorizationHandler<>) || definition == typeof(AuthorizationHandler<,>)
            ? entryPoint.GetGenericArguments()[0]
            : null;
    }
}
