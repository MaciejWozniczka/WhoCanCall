using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Authorization;

namespace WhoCanCall;

/// <summary>The policies of one endpoint, or the reason why the application cannot build them.</summary>
/// <param name="Middleware">Checked by the authorization middleware.</param>
/// <param name="Filter">Checked by MVC after the middleware.</param>
/// <param name="Error">Null when the policies are correct.</param>
internal sealed record EndpointPolicies(
    AuthorizationPolicy? Middleware = null, AuthorizationPolicy? Filter = null, string? Error = null);

/// <summary>Builds the policies of an endpoint exactly like <c>AuthorizationMiddleware</c> and MVC.</summary>
internal sealed class PolicyReader(IAuthorizationPolicyProvider? policyProvider)
{
    public async Task<EndpointPolicies> ReadAsync(Endpoint endpoint, IReadOnlyList<AuthorizeFilter> filters)
    {
        if (policyProvider is null)
        {
            return new EndpointPolicies(
                Error: filters.Count > 0 || HasPolicies(endpoint) ? "no authorization services" : null);
        }

        try
        {
            foreach (var name in endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().Select(data => data.Policy))
            {
                if (!string.IsNullOrWhiteSpace(name) && await policyProvider.GetPolicyAsync(name) is null)
                {
                    return new EndpointPolicies(Error: $"missing policy {name}");
                }
            }

            return new EndpointPolicies(
                await CombineAsync(policyProvider, endpoint),
                filters.Count > 0 ? await CombineFiltersAsync(policyProvider, endpoint, filters) : null);
        }
        catch (Exception exception)
        {
            // One mistake must not block the whole matrix. The provider and the attributes are application code,
            // so any exception type is possible. A real request would fail as well.
            return new EndpointPolicies(Error: $"invalid policy: {exception.GetType().Name}");
        }
    }

    /// <summary>Whether the endpoint has any metadata that asks for authorization.</summary>
    public static bool HasPolicies(Endpoint endpoint) =>
        endpoint.Metadata.GetMetadata<IAuthorizeData>() is not null
        || endpoint.Metadata.GetMetadata<AuthorizationPolicy>() is not null
        || endpoint.Metadata.GetMetadata<IAuthorizationRequirementData>() is not null;

    private static async Task<AuthorizationPolicy?> CombineAsync(
        IAuthorizationPolicyProvider policyProvider, Endpoint endpoint)
    {
        // Applies DefaultPolicy, and FallbackPolicy when there is neither IAuthorizeData nor a policy object.
        var policy = await AuthorizationPolicy.CombineAsync(
            policyProvider,
            endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>(),
            endpoint.Metadata.GetOrderedMetadata<AuthorizationPolicy>());

        var requirementData = endpoint.Metadata.GetOrderedMetadata<IAuthorizationRequirementData>();
        if (requirementData.Count == 0)
        {
            return policy;
        }

        var requirements = new AuthorizationPolicyBuilder()
            .AddRequirements(requirementData.SelectMany(data => data.GetRequirements()).ToArray())
            .Build();

        return policy is null ? requirements : AuthorizationPolicy.Combine(policy, requirements);
    }

    /// <summary>
    /// Only the last <see cref="AuthorizeFilter"/> runs, with the policies of all of them and of the endpoint.
    /// </summary>
    private static async Task<AuthorizationPolicy> CombineFiltersAsync(
        IAuthorizationPolicyProvider policyProvider, Endpoint endpoint, IReadOnlyList<AuthorizeFilter> filters)
    {
        var builder = new AuthorizationPolicyBuilder();
        foreach (var filter in filters)
        {
            builder.Combine(filter.Policy
                ?? await AuthorizationPolicy.CombineAsync(filter.PolicyProvider ?? policyProvider, filter.AuthorizeData ?? [])
                ?? throw new InvalidOperationException("AuthorizeFilter has no policy."));
        }

        // Before .NET 11 the filter sees only IAuthorizeData, so it applies FallbackPolicy more often.
        var endpointPolicy = AspNetCoreVersion.IsAtLeast11
            ? await CombineAsync(policyProvider, endpoint)
            : await AuthorizationPolicy.CombineAsync(
                policyProvider, endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>());

        return (endpointPolicy is null ? builder : builder.Combine(endpointPolicy)).Build();
    }
}
