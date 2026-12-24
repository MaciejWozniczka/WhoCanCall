using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;

namespace WhoCanCall;

/// <summary>Requirements that depend only on the user.</summary>
internal static class KnownRequirements
{
    /// <summary>Exact types only: a subclass may behave differently.</summary>
    private static readonly HashSet<Type> Types =
    [
        typeof(DenyAnonymousAuthorizationRequirement),
        typeof(RolesAuthorizationRequirement),
        typeof(ClaimsAuthorizationRequirement),
        typeof(NameAuthorizationRequirement),
    ];

    public static bool Contains(IAuthorizationRequirement requirement) => Types.Contains(requirement.GetType());

    /// <summary>Known requirements are their own handlers, so the framework's logic decides, not a copy of it.</summary>
    public static async Task<bool> IsMetAsync(IAuthorizationRequirement requirement, ClaimsPrincipal user)
    {
        var context = new AuthorizationHandlerContext([requirement], user, resource: null);
        await ((IAuthorizationHandler)requirement).HandleAsync(context);
        return context.HasSucceeded;
    }
}
