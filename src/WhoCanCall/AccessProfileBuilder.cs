using System.Security.Claims;

namespace WhoCanCall;

/// <summary>Describes a signed-in caller with roles, claims and a user name.</summary>
public sealed class AccessProfileBuilder
{
    private readonly List<Claim> _claims = [];
    private readonly List<string> _schemes = [];

    internal AccessProfileBuilder()
    {
    }

    /// <summary>Adds a role.</summary>
    /// <param name="role">The role name. Case matters, as in ASP.NET Core.</param>
    public AccessProfileBuilder WithRole(string role) => WithClaim(ClaimTypes.Role, role);

    /// <summary>Sets the user name checked by <c>RequireUserName</c>.</summary>
    /// <param name="name">The user name.</param>
    public AccessProfileBuilder WithUserName(string name)
    {
        if (_claims.Any(claim => claim.Type == ClaimTypes.Name))
        {
            throw new InvalidOperationException("The user name was already set.");
        }

        return WithClaim(ClaimTypes.Name, name);
    }

    /// <summary>Adds a claim.</summary>
    /// <param name="type">The claim type.</param>
    /// <param name="value">The claim value.</param>
    public AccessProfileBuilder WithClaim(string type, string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(type);
        ArgumentException.ThrowIfNullOrWhiteSpace(value);

        _claims.Add(new Claim(type, value));
        return this;
    }

    /// <summary>Adds the scopes of an access token as one <c>scope</c> claim, separated by spaces.</summary>
    /// <param name="scopes">
    /// The scopes. If your tokens use another claim, write <c>.WithClaim("scp", "orders.read orders.write")</c>.
    /// </param>
    public AccessProfileBuilder WithScopes(params string[] scopes)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        if (scopes.Any(scope => string.IsNullOrEmpty(scope) || scope.Any(char.IsWhiteSpace)))
        {
            throw new ArgumentException("A scope cannot be empty or contain spaces.", nameof(scopes));
        }

        return WithClaim("scope", string.Join(' ', scopes));
    }

    /// <summary>
    /// Says which authentication scheme the caller signs in with. Call it again when several schemes see the same
    /// caller with the same claims. Schemes that you do not name treat the caller as anonymous.
    /// </summary>
    /// <param name="scheme">The name of a registered scheme.</param>
    public AccessProfileBuilder WithScheme(string scheme)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scheme);

        _schemes.Add(scheme);
        return this;
    }

    internal AccessProfile Build(string name) => new(name, isAuthenticated: true, _claims, _schemes);
}
