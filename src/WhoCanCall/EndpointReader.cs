using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
#if NET9_0_OR_GREATER
using Microsoft.AspNetCore.StaticAssets;
#endif

namespace WhoCanCall;

/// <summary>Reads controller and minimal API endpoints; both are <see cref="RouteEndpoint"/>.</summary>
internal static class EndpointReader
{
    private const string AnyMethod = "ANY";

    public static IReadOnlyList<RouteEndpoint> Read(EndpointDataSource source) =>
    [
        .. source.Endpoints
            .OfType<RouteEndpoint>()
            // MVC adds endpoints that exist only to generate links; no request can reach them.
            .Where(endpoint => endpoint.Metadata.GetMetadata<ISuppressMatchingMetadata>()?.SuppressMatching != true),
    ];

    public static IReadOnlyList<string> GetMethods(Endpoint endpoint)
    {
        var methods = endpoint.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods;
        return methods is { Count: > 0 } ? [.. methods.Distinct(StringComparer.OrdinalIgnoreCase)] : [AnyMethod];
    }

    public static string GetPath(RouteEndpoint endpoint)
    {
        var path = endpoint.RoutePattern.RawText ?? string.Empty;

        // Conventional MVC routes share one template, e.g. {controller=Home}/{action=Index}.
        foreach (var (name, value) in endpoint.RoutePattern.RequiredValues)
        {
            if (value is string { Length: > 0 } text)
            {
                path = Regex.Replace(
                    path, $@"\{{{Regex.Escape(name)}([=:?][^}}]*)?\}}", _ => text, RegexOptions.IgnoreCase);
            }
        }

        // Routing ignores a trailing slash, e.g. MapGroup("/users").MapGet("/").
        return "/" + path.TrimStart('~').Trim('/');
    }

    /// <summary>The path, with the hosts that the endpoint is limited to.</summary>
    public static string GetLabel(RouteEndpoint endpoint)
    {
        var hosts = endpoint.Metadata.GetMetadata<IHostMetadata>()?.Hosts ?? [];
        return hosts.Count == 0
            ? GetPath(endpoint)
            : $"{GetPath(endpoint)} [host: {string.Join(", ", hosts.Order(StringComparer.Ordinal))}]";
    }

    /// <summary>
    /// <c>MapStaticAssets()</c> puts a public <c>StaticAssetDescriptor</c> in the metadata of every file.
    /// </summary>
    public static bool IsStaticAsset(Endpoint endpoint) =>
#if NET9_0_OR_GREATER
        endpoint.Metadata.GetMetadata<StaticAssetDescriptor>() is not null;
#else
        // The type does not exist in .NET 8, but a .NET 9 application loads this build of the library.
        endpoint.Metadata.Any(item => item.GetType().FullName == "Microsoft.AspNetCore.StaticAssets.StaticAssetDescriptor");
#endif
}
