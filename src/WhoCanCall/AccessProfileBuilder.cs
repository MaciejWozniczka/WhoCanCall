using System.Security.Claims;

namespace WhoCanCall;

/// <summary>Describes a signed-in caller with roles, claims and a user name.</summary>
public sealed class AccessProfileBuilder
{
    private readonly List<Claim> _claims = [];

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

    internal AccessProfile Build(string name) => new(name, isAuthenticated: true, _claims);
}
