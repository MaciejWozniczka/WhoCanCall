using System.Security.Claims;

namespace WhoCanCall;

/// <summary>A kind of caller. Each profile is one column of the matrix.</summary>
public sealed class AccessProfile
{
    internal AccessProfile(
        string name, bool isAuthenticated, IEnumerable<Claim> claims, IEnumerable<string>? schemes = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (name != name.Trim() || name.Contains("  ") || name.Any(char.IsControl))
        {
            throw new ArgumentException("A profile name is a column header, so it cannot contain extra spaces or line breaks.", nameof(name));
        }

        Name = name;
        IsAuthenticated = isAuthenticated;
        Claims = [.. claims];
        Schemes = [.. schemes ?? []];
        User = isAuthenticated
            ? new ClaimsPrincipal(new ClaimsIdentity(Claims, authenticationType: "WhoCanCall"))
            : AnonymousUser;
    }

    /// <summary>What a policy sees when nobody is signed in with its schemes.</summary>
    internal static ClaimsPrincipal AnonymousUser { get; } = new(new ClaimsIdentity());

    /// <summary>The column name.</summary>
    public string Name { get; }

    /// <summary>Whether the caller is signed in.</summary>
    public bool IsAuthenticated { get; }

    /// <summary>The claims of the caller, including roles and the user name.</summary>
    public IReadOnlyList<Claim> Claims { get; }

    /// <summary>
    /// The authentication schemes that see this caller. Empty when the test did not name any: the default scheme
    /// sees the caller, and nothing is known about the others.
    /// </summary>
    public IReadOnlyList<string> Schemes { get; }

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
