using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Authorization;

namespace WhoCanCall;

/// <summary>Builds the policies of an endpoint exactly like <c>AuthorizationMiddleware</c> and MVC.</summary>
internal sealed class PolicyReader(IAuthorizationPolicyProvider? policyProvider)
{
    /// <summary>Returns the policy, or the reason why the application cannot build it.</summary>
    public async Task<(AuthorizationPolicy? Policy, string? Error)> ReadAsync(Endpoint endpoint)
    {
        var authorizeData = endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>();
        var policies = endpoint.Metadata.GetOrderedMetadata<AuthorizationPolicy>();
        var requirementData = endpoint.Metadata.GetOrderedMetadata<IAuthorizationRequirementData>();

        if (policyProvider is null)
        {
            return authorizeData.Count + policies.Count + requirementData.Count == 0
                ? (null, null)
                : (null, "no authorization services");
        }

        try
        {
            foreach (var name in authorizeData.Select(data => data.Policy))
            {
                if (!string.IsNullOrWhiteSpace(name) && await policyProvider.GetPolicyAsync(name) is null)
                {
                    return (null, $"missing policy {name}");
                }
            }

            return (await CombineAsync(policyProvider, authorizeData, policies, requirementData), null);
        }
        catch (Exception exception)
        {
            return (null, DescribeError(exception));
        }
    }

    /// <summary>
    /// Builds the policy that MVC checks after the middleware. Only the last <see cref="AuthorizeFilter"/> runs,
    /// with the policies of all of them and of the endpoint.
    /// </summary>
    public async Task<(AuthorizationPolicy? Policy, string? Error)> ReadFiltersAsync(
        Endpoint endpoint, IReadOnlyList<AuthorizeFilter> filters)
    {
        if (filters.Count == 0)
        {
            return (null, null);
        }

        if (policyProvider is null)
        {
            return (null, "no authorization services");
        }

        try
        {
            var builder = new AuthorizationPolicyBuilder();
            foreach (var filter in filters)
            {
                builder.Combine(filter.Policy
                    ?? await AuthorizationPolicy.CombineAsync(filter.PolicyProvider ?? policyProvider, filter.AuthorizeData ?? [])
                    ?? throw new InvalidOperationException("AuthorizeFilter has no policy."));
            }

            // Before .NET 11 the filter sees only IAuthorizeData, so it applies FallbackPolicy more often.
            var authorizeData = endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>();
            var endpointPolicy = AspNetCoreVersion.IsAtLeast11
                ? await CombineAsync(
                    policyProvider,
                    authorizeData,
                    endpoint.Metadata.GetOrderedMetadata<AuthorizationPolicy>(),
                    endpoint.Metadata.GetOrderedMetadata<IAuthorizationRequirementData>())
                : await AuthorizationPolicy.CombineAsync(policyProvider, authorizeData);
            if (endpointPolicy is not null)
            {
                builder.Combine(endpointPolicy);
            }

            return (builder.Build(), null);
        }
        catch (Exception exception)
        {
            return (null, DescribeError(exception));
        }
    }

    /// <summary>
    /// One mistake must not block the whole matrix. The provider and the attributes are application code,
    /// so any exception type is possible. A real request would fail as well.
    /// </summary>
    private static string DescribeError(Exception exception) => $"invalid policy: {exception.GetType().Name}";

    private static async Task<AuthorizationPolicy?> CombineAsync(
        IAuthorizationPolicyProvider policyProvider,
        IReadOnlyList<IAuthorizeData> authorizeData,
        IReadOnlyList<AuthorizationPolicy> policies,
        IReadOnlyList<IAuthorizationRequirementData> requirementData)
    {
        // Applies DefaultPolicy, and FallbackPolicy when there is neither IAuthorizeData nor a policy object.
        var policy = await AuthorizationPolicy.CombineAsync(policyProvider, authorizeData, policies);
        if (requirementData.Count == 0)
        {
            return policy;
        }

        var requirements = new AuthorizationPolicyBuilder()
            .AddRequirements(requirementData.SelectMany(data => data.GetRequirements()).ToArray())
            .Build();

        return policy is null ? requirements : AuthorizationPolicy.Combine(policy, requirements);
    }
}
