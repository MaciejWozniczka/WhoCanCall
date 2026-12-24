using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Template;

namespace WhoCanCall;

/// <summary>Finds the endpoint that answers a request, by the rules of ASP.NET Core routing.</summary>
internal sealed class RequestRouter(
    IReadOnlyList<RouteEndpoint> endpoints, Func<RouteEndpoint, bool> isExcluded, ParameterPolicyFactory? policyFactory)
{
    /// <exception cref="InvalidOperationException">No endpoint matches, or the library cannot choose one.</exception>
    public RouteEndpoint Find(PlannedRequest request)
    {
        var path = PathString.FromUriComponent(request.Path);
        var matches = endpoints
            .Where(endpoint => AcceptsMethod(endpoint, request.Method) && IsMatch(endpoint, path))
            .GroupBy(endpoint => (endpoint.Order, endpoint.RoutePattern.InboundPrecedence, AcceptsAnyMethod(endpoint)))
            .MinBy(group => group.Key)?
            // Only now: an excluded endpoint still answers its address, so no other one may take its place.
            .Where(endpoint => !isExcluded(endpoint)).ToList() ?? [];

        return matches.Count switch
        {
            1 => matches[0],
            0 => throw new InvalidOperationException($"No endpoint in the matrix answers {request}."),
            _ => throw new InvalidOperationException(
                $"{matches.Count} endpoints can answer {request}. Leave out the others with .Exclude(...)."),
        };
    }

    private static bool AcceptsAnyMethod(Endpoint endpoint) =>
        EndpointReader.GetMethods(endpoint) is [EndpointReader.AnyMethod];

    private static bool AcceptsMethod(Endpoint endpoint, HttpMethod method) =>
        AcceptsAnyMethod(endpoint)
        || EndpointReader.GetMethods(endpoint).Contains(method.Method, StringComparer.OrdinalIgnoreCase);

    private bool IsMatch(RouteEndpoint endpoint, PathString path)
    {
        var pattern = endpoint.RoutePattern;
        var values = new RouteValueDictionary();
        var matcher = new TemplateMatcher(new RouteTemplate(pattern), new RouteValueDictionary(pattern.Defaults));

        return matcher.TryMatch(path, values)
            // A conventional MVC route has one endpoint for each action, all with the same template.
            && pattern.RequiredValues.All(required =>
                pattern.GetParameter(required.Key) is null
                || string.Equals($"{required.Value}", $"{values[required.Key]}", StringComparison.OrdinalIgnoreCase))
            && pattern.ParameterPolicies.All(parameter => parameter.Value.All(reference =>
                policyFactory?.Create(pattern.GetParameter(parameter.Key), reference) is not IRouteConstraint constraint
                || constraint.Match(null, null, parameter.Key, values, RouteDirection.IncomingRequest)));
    }
}
