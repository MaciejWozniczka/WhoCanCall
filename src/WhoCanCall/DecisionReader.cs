using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Filters;

namespace WhoCanCall;

/// <summary>Finds out whether somebody decided who can call an endpoint.</summary>
internal static class DecisionReader
{
    public static AccessDecision Read(Endpoint endpoint, bool hasFallbackPolicy)
    {
        var metadata = endpoint.Metadata;
        var authorizeFilterScopes = MvcFilterReader.GetAuthorizeFilterScopes(endpoint);

        if (metadata.GetMetadata<IAllowAnonymous>() is not null
            || metadata.GetMetadata<IAuthorizeData>() is not null
            || authorizeFilterScopes.Any(scope => scope > FilterScope.Global))
        {
            return AccessDecision.Explicit;
        }

        // A short-circuited endpoint silently ignores policies, but MVC filters still run.
        var usesPolicies = !ShortCircuit.IsUsedBy(endpoint);
        if (usesPolicies
            && (metadata.GetMetadata<AuthorizationPolicy>() is not null
                || metadata.GetMetadata<IAuthorizationRequirementData>() is not null))
        {
            return AccessDecision.Explicit;
        }

        return authorizeFilterScopes.Count > 0 || (usesPolicies && hasFallbackPolicy)
            ? AccessDecision.Global
            : AccessDecision.None;
    }
}
