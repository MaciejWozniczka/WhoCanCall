using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;

namespace WhoCanCall;

internal static class RequirementName
{
    /// <summary>The name that the author of the policy knows.</summary>
    public static string Of(IAuthorizationRequirement requirement) =>
        requirement is AssertionRequirement ? "RequireAssertion" : requirement.GetType().Name;
}
