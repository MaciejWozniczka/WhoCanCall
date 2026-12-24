using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.AspNetCore.Mvc.Filters;

namespace WhoCanCall;

/// <summary>Reads the MVC filters of an endpoint, including global ones.</summary>
internal static class MvcFilterReader
{
    /// <summary>The scopes, e.g. <see cref="FilterScope.Global"/>, at which <see cref="AuthorizeFilter"/> is used.</summary>
    public static IReadOnlyList<int> GetAuthorizeFilterScopes(Endpoint endpoint) =>
    [
        .. GetFilters(endpoint)
            .Where(descriptor => typeof(AuthorizeFilter).IsAssignableFrom(GetFilterType(descriptor.Filter)))
            .Select(descriptor => descriptor.Scope),
    ];

    /// <summary>The names of filters that may reject the user after the middleware let the request through.</summary>
    public static IReadOnlyList<string> FindUnknownFilters(Endpoint endpoint)
    {
        var allowAnonymous = endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null;

        return GetFilters(endpoint)
            .Select(descriptor => GetFilterType(descriptor.Filter))
            .Where(type => MayRejectUser(type, allowAnonymous))
            .Select(type => type.Name)
            .ToList();
    }

    private static IEnumerable<FilterDescriptor> GetFilters(Endpoint endpoint) =>
        endpoint.Metadata.GetMetadata<ActionDescriptor>()?.FilterDescriptors ?? [];

    private static Type GetFilterType(IFilterMetadata filter) => filter switch
    {
        TypeFilterAttribute typeFilter => typeFilter.ImplementationType,
        ServiceFilterAttribute serviceFilter => serviceFilter.ServiceType,
        _ => filter.GetType(),
    };

    private static bool MayRejectUser(Type type, bool allowAnonymous)
    {
        // Only the framework's own filter is sure to respect [AllowAnonymous]; a subclass can override it.
        if (type == typeof(AuthorizeFilter))
        {
            return !allowAnonymous;
        }

        // Other framework filters, e.g. antiforgery and RequireHttps, do not check who the user is.
        if (type.Assembly.GetName().Name?.StartsWith("Microsoft.AspNetCore.", StringComparison.Ordinal) == true)
        {
            return false;
        }

        // A custom factory does not reveal which filter it creates.
        return typeof(IAuthorizationFilter).IsAssignableFrom(type)
            || typeof(IAsyncAuthorizationFilter).IsAssignableFrom(type)
            || typeof(IFilterFactory).IsAssignableFrom(type);
    }
}
