using Microsoft.AspNetCore.Http;

namespace WhoCanCall;

internal static class ShortCircuit
{
    /// <summary>
    /// <c>.ShortCircuit()</c> runs the endpoint inside the routing middleware, before authorization.
    /// Its metadata type is internal in ASP.NET Core, so only the name can be checked.
    /// </summary>
    public static bool IsUsedBy(Endpoint endpoint) => endpoint.Metadata.Any(
        item => item.GetType().FullName == "Microsoft.AspNetCore.Routing.ShortCircuit.ShortCircuitMetadata");
}
