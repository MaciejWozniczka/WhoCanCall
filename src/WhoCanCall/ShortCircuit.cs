using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

namespace WhoCanCall;

/// <summary><c>.ShortCircuit()</c> runs the endpoint inside the routing middleware, before authorization.</summary>
internal static class ShortCircuit
{
    /// <summary>
    /// The metadata type is internal before .NET 11, and the interface that replaced it does not exist in the
    /// versions this library is built for. So only the names can be checked.
    /// </summary>
    public static bool IsUsedBy(Endpoint endpoint) => endpoint.Metadata.Any(item =>
        item.GetType().FullName == "Microsoft.AspNetCore.Routing.ShortCircuit.ShortCircuitMetadata"
        || item.GetType().GetInterface("Microsoft.AspNetCore.Routing.IShortCircuitMetadata") is not null);

    /// <summary>
    /// Whether ASP.NET Core answers every request with an error, because authorization would be ignored.
    /// Before .NET 11 it notices only <see cref="IAuthorizeData"/>.
    /// </summary>
    public static bool IsRefusedFor(Endpoint endpoint) =>
        endpoint.Metadata.GetMetadata<IAuthorizeData>() is not null
        || (AspNetCoreVersion.IsAtLeast11
            && (endpoint.Metadata.GetMetadata<AuthorizationPolicy>() is not null
                || endpoint.Metadata.GetMetadata<IAuthorizationRequirementData>() is not null));
}
