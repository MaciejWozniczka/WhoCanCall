using System.Security.Claims;

namespace WhoCanCall;

/// <summary>A kind of caller. Each profile is one column of the matrix.</summary>
public sealed class AccessProfile
{
    internal AccessProfile(string name, bool isAuthenticated, IEnumerable<Claim> claims)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (name != name.Trim() || name.Contains("  ") || name.Any(char.IsControl))
        {
            throw new ArgumentException("A profile name is a column header, so it cannot contain extra spaces or line breaks.", nameof(name));
        }

        Name = name;
        IsAuthenticated = isAuthenticated;
        Claims = [.. claims];
        User = new ClaimsPrincipal(isAuthenticated
            ? new ClaimsIdentity(Claims, authenticationType: "WhoCanCall")
            : new ClaimsIdentity());
    }

    /// <summary>The column name.</summary>
    public string Name { get; }

    /// <summary>Whether the caller is signed in.</summary>
    public bool IsAuthenticated { get; }

    /// <summary>The claims of the caller, including roles and the user name.</summary>
    public IReadOnlyList<Claim> Claims { get; }

    /// <summary>The user as the application sees it, after any <c>IClaimsTransformation</c>.</summary>
    internal ClaimsPrincipal User { get; }

    internal static AccessProfile Anonymous() => new("Anonymous", false, []);

    internal static AccessProfile Authenticated() => new("Authenticated", true, []);

    internal static AccessProfile WithRoles(string[] roles)
    {
        ArgumentNullException.ThrowIfNull(roles);

        if (roles.Length == 0)
        {
            throw new ArgumentException("Provide at least one role, or use Authenticated().", nameof(roles));
        }

        var builder = new AccessProfileBuilder();
        foreach (var role in roles)
        {
            builder.WithRole(role);
        }

        return builder.Build(string.Join("+", roles));
    }
}
