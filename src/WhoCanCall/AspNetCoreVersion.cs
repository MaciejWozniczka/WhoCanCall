using Microsoft.AspNetCore.Authorization;

namespace WhoCanCall;

/// <summary>The version that the tested application runs on, which can be newer than this build of the library.</summary>
internal static class AspNetCoreVersion
{
    public static bool IsAtLeast11 { get; } = typeof(AuthorizationPolicy).Assembly.GetName().Version is { Major: >= 11 };
}
