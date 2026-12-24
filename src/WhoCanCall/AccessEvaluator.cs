using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall;

/// <summary>The results of one endpoint and the sorted names of whatever made some of them unknown.</summary>
internal sealed record Evaluation(IReadOnlyList<Access> Results, IReadOnlyList<string> UnknownReasons);

/// <summary>Evaluates endpoint metadata the way the authorization middleware does, without a request.</summary>
internal sealed class AccessEvaluator
{
    private readonly PolicyReader _policyReader;
    private readonly IAuthenticationSchemeProvider? _schemeProvider;
    private readonly CustomHandlers _customHandlers;
    private readonly IReadOnlyList<string> _replacedServices;

    public AccessEvaluator(IServiceProvider services)
    {
        _policyReader = new PolicyReader(services.GetService<IAuthorizationPolicyProvider>());
        _schemeProvider = services.GetService<IAuthenticationSchemeProvider>();
        _customHandlers = new CustomHandlers(services.GetServices<IAuthorizationHandler>());
        _replacedServices = new[]
        {
            FindReplaced<IPolicyEvaluator, PolicyEvaluator>(services),
            FindReplaced<IAuthorizationService, DefaultAuthorizationService>(services),
            FindReplaced<IAuthorizationEvaluator, DefaultAuthorizationEvaluator>(services),
            FindReplaced<IAuthorizationHandlerProvider, DefaultAuthorizationHandlerProvider>(services),
            FindReplaced<IAuthorizationHandlerContextFactory, DefaultAuthorizationHandlerContextFactory>(services),
        }.OfType<string>().ToList();
    }

    public async Task<Evaluation> EvaluateAsync(RouteEndpoint endpoint, IReadOnlyList<AccessProfile> profiles)
    {
        if (endpoint.Metadata.GetMetadata<IDynamicEndpointMetadata>()?.IsDynamic == true)
        {
            return AllUnknown(profiles, ["dynamic endpoint"]);
        }

        // Filters run after the middleware: they can turn OK into a rejection, but not the other way round.
        var filters = MvcFilterReader.FindUnknownFilters(endpoint);

        if (ShortCircuit.IsUsedBy(endpoint))
        {
            // The authorization middleware never runs. ASP.NET Core only refuses this for IAuthorizeData.
            return endpoint.Metadata.GetMetadata<IAuthorizeData>() is null
                ? AllAllowedUnless(profiles, filters)
                : AllUnknown(profiles, ["[Authorize] with ShortCircuit"]);
        }

        // Before [AllowAnonymous]: the middleware builds the policy first, and a broken one fails every request.
        var (policy, error) = await _policyReader.ReadAsync(endpoint);
        if (error is not null)
        {
            return AllUnknown(profiles, [error]);
        }

        // Also before [AllowAnonymous]: the middleware signs the user in first, and an unknown scheme throws.
        var missingSchemes = await FindMissingSchemesAsync(policy);
        if (missingSchemes.Count > 0)
        {
            return AllUnknown(profiles, missingSchemes);
        }

        if (policy is null || endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null)
        {
            return AllAllowedUnless(profiles, filters);
        }

        return await EvaluatePolicyAsync(policy, profiles, filters);
    }

    private async Task<IReadOnlyList<string>> FindMissingSchemesAsync(AuthorizationPolicy? policy)
    {
        var missing = new List<string>();
        foreach (var scheme in policy?.AuthenticationSchemes ?? [])
        {
            if (_schemeProvider is null || await _schemeProvider.GetSchemeAsync(scheme) is null)
            {
                missing.Add($"missing scheme {scheme}");
            }
        }

        return missing;
    }

    private async Task<Evaluation> EvaluatePolicyAsync(
        AuthorizationPolicy policy, IReadOnlyList<AccessProfile> profiles, IReadOnlyList<string> filters)
    {
        var known = policy.Requirements
            .Where(requirement => KnownRequirements.Contains(requirement) && !_customHandlers.Handles(requirement))
            .ToList();

        // These may turn a rejection into OK as well, so no result is certain.
        string[] overriding = [.. _replacedServices, .. _customHandlers.Universal];

        var defaultScheme = _schemeProvider is null ? null : await _schemeProvider.GetDefaultAuthenticateSchemeAsync();
        if (policy.AuthenticationSchemes.Count == 0 && defaultScheme is null)
        {
            // Nobody can sign in, and a rejection fails with an exception instead of a 401.
            overriding = [.. overriding, "no default authentication scheme"];
        }

        // A profile is signed in with the default scheme. Another scheme may not see that user, or see other roles.
        var otherSchemes = policy.AuthenticationSchemes
            .Where(scheme => scheme != defaultScheme?.Name)
            .Select(scheme => $"scheme {scheme}")
            .ToList();

        string[] withholdingOk =
        [
            .. filters,
            .. policy.Requirements.Except(known).SelectMany(DescribeUnknown),
        ];

        var results = new List<Access>(profiles.Count);
        foreach (var profile in profiles)
        {
            results.Add(overriding.Length > 0 || (otherSchemes.Count > 0 && profile.IsAuthenticated)
                ? Access.Unknown
                : await EvaluateProfileAsync(known, profile, withholdingOk.Length > 0));
        }

        return Create(results, [.. overriding, .. otherSchemes, .. withholdingOk]);
    }

    private static async Task<Access> EvaluateProfileAsync(
        IReadOnlyList<IAuthorizationRequirement> known, AccessProfile profile, bool hasUnknown)
    {
        foreach (var requirement in known)
        {
            if (!await KnownRequirements.IsMetAsync(requirement, profile.User))
            {
                return profile.IsAuthenticated ? Access.Forbidden : Access.Unauthorized;
            }
        }

        return hasUnknown ? Access.Unknown : Access.Allowed;
    }

    /// <summary>A built-in requirement is unknown only because of its custom handlers, so those are named.</summary>
    private IEnumerable<string> DescribeUnknown(IAuthorizationRequirement requirement)
    {
        if (KnownRequirements.Contains(requirement))
        {
            return _customHandlers.NamesFor(requirement);
        }

        return [requirement is AssertionRequirement ? "RequireAssertion" : requirement.GetType().Name];
    }

    private static string? FindReplaced<TService, TDefault>(IServiceProvider services) where TService : class
    {
        var service = services.GetService<TService>();

        // Compare assemblies, not types: .NET 10 registers an internal subclass of DefaultAuthorizationService.
        return service is null || service.GetType().Assembly == typeof(TDefault).Assembly
            ? null
            : service.GetType().Name;
    }

    private static Evaluation AllUnknown(IReadOnlyList<AccessProfile> profiles, IReadOnlyList<string> reasons) =>
        Create(profiles.Select(_ => Access.Unknown), reasons);

    private static Evaluation AllAllowedUnless(IReadOnlyList<AccessProfile> profiles, IReadOnlyList<string> reasons) =>
        Create(profiles.Select(_ => reasons.Count > 0 ? Access.Unknown : Access.Allowed), reasons);

    private static Evaluation Create(IEnumerable<Access> results, IEnumerable<string> reasons)
    {
        var final = results.ToList();
        return new Evaluation(
            final,
            final.Contains(Access.Unknown) ? [.. reasons.Distinct().Order(StringComparer.Ordinal)] : []);
    }
}
