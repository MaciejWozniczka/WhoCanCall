using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall;

/// <summary>The results of one endpoint and the sorted names of whatever made some of them unknown.</summary>
internal sealed record Evaluation(IReadOnlyList<Access> Results, IReadOnlyList<string> UnknownReasons);

/// <summary>Evaluates endpoint metadata the way the authorization middleware and MVC do, without a request.</summary>
internal sealed class AccessEvaluator
{
    private readonly PolicyReader _policyReader;
    private readonly Schemes _schemes;
    private readonly CustomHandlers _customHandlers;
    private readonly UserRequirements _userRequirements;
    private readonly IReadOnlyList<string> _replacedServices;

    /// <param name="services">A scope of the application.</param>
    /// <param name="userRequirementTypes">The requirements whose handlers may run.</param>
    public AccessEvaluator(IServiceProvider services, IReadOnlyCollection<Type> userRequirementTypes)
    {
        _policyReader = new PolicyReader(services.GetService<IAuthorizationPolicyProvider>());
        _schemes = new Schemes(services, services.GetService<IAuthenticationSchemeProvider>());
        _customHandlers = new CustomHandlers(services.GetServices<IAuthorizationHandler>());
        _userRequirements = new UserRequirements(services, userRequirementTypes);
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
        var unknownFilters = MvcFilterReader.FindUnknownFilters(endpoint);
        var authorizeFilters = MvcFilterReader.GetAuthorizeFilters(endpoint);
        var filtersAllowAnonymous = MvcFilterReader.AllowsAnonymous(endpoint);

        if (ShortCircuit.IsUsedBy(endpoint))
        {
            // The authorization middleware never runs. ASP.NET Core only refuses this for IAuthorizeData.
            // An AuthorizeFilter does run, but whether anybody is signed in by then depends on the middleware order.
            return endpoint.Metadata.GetMetadata<IAuthorizeData>() is not null
                ? AllUnknown(profiles, ["[Authorize] with ShortCircuit"])
                : AllAllowedUnless(profiles, authorizeFilters.Count > 0 && !filtersAllowAnonymous
                    ? [.. unknownFilters, nameof(AuthorizeFilter)]
                    : unknownFilters);
        }

        // Before [AllowAnonymous]: the policies are built first, and a broken one fails every request.
        var (policy, error) = await _policyReader.ReadAsync(endpoint);
        var (filterPolicy, filterError) = await _policyReader.ReadFiltersAsync(endpoint, authorizeFilters);
        if ((error ?? filterError) is { } reason)
        {
            return AllUnknown(profiles, [reason]);
        }

        // Also before [AllowAnonymous]: the user is signed in first, and an unknown scheme throws.
        var missingSchemes = await FindMissingSchemesAsync(policy, filterPolicy);
        if (missingSchemes.Count > 0)
        {
            return AllUnknown(profiles, missingSchemes);
        }

        var steps = new List<PolicyStep>();
        if (policy is not null && endpoint.Metadata.GetMetadata<IAllowAnonymous>() is null)
        {
            steps.Add(await CreateStepAsync(policy, isFilter: false));
        }

        if (filterPolicy is not null && !filtersAllowAnonymous)
        {
            // Without schemes of its own, the filter takes whatever the middleware left behind.
            var step = await CreateStepAsync(filterPolicy, isFilter: true);
            steps.Add(filterPolicy.AuthenticationSchemes.Count == 0 && policy?.AuthenticationSchemes.Count > 0
                ? step with { Overriding = [.. step.Overriding, nameof(AuthorizeFilter)] }
                : step);
        }

        return await EvaluateStepsAsync(endpoint, profiles, steps, unknownFilters);
    }

    private async Task<Evaluation> EvaluateStepsAsync(
        Endpoint endpoint, IReadOnlyList<AccessProfile> profiles, List<PolicyStep> steps, IReadOnlyList<string> unknownFilters)
    {
        var reasons = steps.SelectMany(step => step.Overriding.Concat(step.Unknown)).Concat(unknownFilters).ToList();
        var results = new List<Access>(profiles.Count);
        foreach (var profile in profiles)
        {
            var result = Access.Allowed;
            foreach (var step in steps)
            {
                result = await EvaluateStepAsync(step, profile, endpoint, reasons);
                if (result != Access.Allowed)
                {
                    break;
                }
            }

            results.Add(result == Access.Allowed && unknownFilters.Count > 0 ? Access.Unknown : result);
        }

        return Create(results, reasons);
    }

    /// <summary>Evaluates one step. The reasons that depend on the profile are added to the list.</summary>
    private async Task<Access> EvaluateStepAsync(
        PolicyStep step, AccessProfile profile, Endpoint endpoint, List<string> reasons)
    {
        if (step.Overriding.Count > 0)
        {
            return Access.Unknown;
        }

        var visibility = await _schemes.FindVisibilityAsync(step.Schemes, profile);
        if (visibility == Visibility.Unknown)
        {
            var defaultScheme = await _schemes.GetDefaultAsync();
            reasons.AddRange(step.Schemes
                .DefaultIfEmpty(defaultScheme)
                .Where(scheme => profile.Schemes.Count > 0 || scheme != defaultScheme)
                .Select(scheme => $"scheme {scheme}"));
            return Access.Unknown;
        }

        var isSignedIn = visibility == Visibility.SignedIn;
        var user = isSignedIn ? profile.User : AccessProfile.AnonymousUser;
        var rejected = isSignedIn ? Access.Forbidden : Access.Unauthorized;
        foreach (var requirement in step.Known)
        {
            if (!await KnownRequirements.IsMetAsync(requirement, user))
            {
                return rejected;
            }
        }

        if (step.DependingOnUser.Count > 0)
        {
            var (areMet, unknownReasons) = await _userRequirements.EvaluateAsync(step.DependingOnUser, user, endpoint);
            if (unknownReasons.Count > 0)
            {
                reasons.AddRange(unknownReasons);
                return Access.Unknown;
            }

            if (!areMet)
            {
                return rejected;
            }
        }

        return step.Unknown.Count > 0 ? Access.Unknown : Access.Allowed;
    }

    private async Task<PolicyStep> CreateStepAsync(AuthorizationPolicy policy, bool isFilter)
    {
        var known = new List<IAuthorizationRequirement>();
        var dependingOnUser = new List<IAuthorizationRequirement>();
        var unknown = new List<string>();
        foreach (var requirement in policy.Requirements)
        {
            if (KnownRequirements.Contains(requirement) && !_customHandlers.Handles(requirement))
            {
                known.Add(requirement);
            }
            else if (!isFilter && _userRequirements.Contains(requirement))
            {
                // Not for a filter: its handlers receive an AuthorizationFilterContext, which needs a request.
                dependingOnUser.Add(requirement);
            }
            else
            {
                unknown.AddRange(DescribeUnknown(requirement));
            }
        }

        // These may turn a rejection into OK as well, so no result is certain.
        List<string> overriding = [.. _replacedServices, .. _customHandlers.Universal];
        if (policy.AuthenticationSchemes.Count == 0 && await _schemes.GetDefaultAsync() is null)
        {
            // Nobody can sign in, and a rejection fails with an exception instead of a 401.
            overriding.Add("no default authentication scheme");
        }

        return new PolicyStep(policy.AuthenticationSchemes, known, dependingOnUser, unknown, overriding);
    }

    private async Task<IReadOnlyList<string>> FindMissingSchemesAsync(params AuthorizationPolicy?[] policies)
    {
        var missing = new List<string>();
        foreach (var scheme in policies.SelectMany(policy => policy?.AuthenticationSchemes ?? []))
        {
            if (!await _schemes.ExistsAsync(scheme))
            {
                missing.Add($"missing scheme {scheme}");
            }
        }

        return missing;
    }

    /// <summary>A built-in requirement is unknown only because of its custom handlers, so those are named.</summary>
    private IEnumerable<string> DescribeUnknown(IAuthorizationRequirement requirement) =>
        KnownRequirements.Contains(requirement)
            ? _customHandlers.NamesFor(requirement)
            : [RequirementName.Of(requirement)];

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

    /// <summary>One check of a policy: by the middleware, or by MVC after it.</summary>
    /// <param name="Schemes">The schemes named in the policy.</param>
    /// <param name="Known">Built-in requirements.</param>
    /// <param name="DependingOnUser">Requirements whose handlers may run.</param>
    /// <param name="Unknown">Names of whatever can turn <c>OK</c> into a rejection.</param>
    /// <param name="Overriding">Names of whatever can change any result.</param>
    private sealed record PolicyStep(
        IReadOnlyList<string> Schemes,
        IReadOnlyList<IAuthorizationRequirement> Known,
        IReadOnlyList<IAuthorizationRequirement> DependingOnUser,
        IReadOnlyList<string> Unknown,
        IReadOnlyList<string> Overriding);
}
