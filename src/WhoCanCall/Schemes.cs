using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace WhoCanCall;

/// <summary>What a policy knows about a profile after it signed the user in with its schemes.</summary>
internal enum Visibility
{
    /// <summary>The policy may or may not see the user, or may see other claims.</summary>
    Unknown,

    /// <summary>For this policy, the user is anonymous.</summary>
    Anonymous,

    /// <summary>The policy sees the user.</summary>
    SignedIn,
}

/// <summary>The authentication schemes of the application.</summary>
internal sealed class Schemes(IServiceProvider services)
{
    private readonly IAuthenticationSchemeProvider? _provider = services.GetService<IAuthenticationSchemeProvider>();

    /// <summary>The scheme used when a policy names none. Null when the application has no default.</summary>
    public async Task<string?> GetDefaultAsync() =>
        _provider is null ? null : (await _provider.GetDefaultAuthenticateSchemeAsync())?.Name;

    /// <summary>Returns the names that are not registered.</summary>
    public async Task<IReadOnlyList<string>> FindMissingAsync(IEnumerable<string> names)
    {
        var missing = new List<string>();
        foreach (var name in names)
        {
            if (_provider is null || await _provider.GetSchemeAsync(name) is null)
            {
                missing.Add(name);
            }
        }

        return missing;
    }

    /// <summary>Compares the schemes named in a policy, or the default one, with those of the profile.</summary>
    public async Task<Visibility> FindVisibilityAsync(IReadOnlyList<string> policySchemes, AccessProfile profile)
    {
        if (!profile.IsAuthenticated)
        {
            return Visibility.Anonymous;
        }

        var defaultScheme = await GetDefaultAsync();
        var used = policySchemes.Count > 0 || defaultScheme is null ? policySchemes : [defaultScheme];
        if (profile.Schemes.Count == 0)
        {
            // Signed in with the default scheme. Nobody said what the other schemes make of this user.
            return used.All(scheme => scheme == defaultScheme) ? Visibility.SignedIn : Visibility.Unknown;
        }

        if (used.Intersect(profile.Schemes, StringComparer.Ordinal).Any())
        {
            return Visibility.SignedIn;
        }

        foreach (var scheme in used)
        {
            if (await MayForwardAsync(scheme))
            {
                return Visibility.Unknown;
            }
        }

        return Visibility.Anonymous;
    }

    /// <summary>A scheme can hand the request over to another one, and then it sees the users of that one.</summary>
    private async Task<bool> MayForwardAsync(string name)
    {
        var scheme = _provider is null ? null : await _provider.GetSchemeAsync(name);
        if (FindOptionsType(scheme?.HandlerType) is not { } optionsType
            || services.GetService(typeof(IOptionsMonitor<>).MakeGenericType(optionsType))
                is not IOptionsMonitor<AuthenticationSchemeOptions> monitor)
        {
            return true;
        }

        var options = monitor.Get(name);
        return (options.ForwardAuthenticate ?? options.ForwardDefault) is not null
            || options.ForwardDefaultSelector is not null;
    }

    /// <summary>Returns null for a handler that does not use the framework's base class.</summary>
    private static Type? FindOptionsType(Type? handler)
    {
        for (var type = handler; type is not null; type = type.BaseType)
        {
            if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(AuthenticationHandler<>))
            {
                return type.GetGenericArguments()[0];
            }
        }

        return null;
    }
}
