using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace WhoCanCall.Conformance;

/// <summary>Test only: signs in whoever is described in the header of the scheme.</summary>
public sealed class TestAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string Main = "Test";
    public const string Alt = "Alt";
    public const string FlagHeader = "X-Flag";
    public const string RejectedHeader = "X-Auth";

    public static string HeaderFor(string scheme) => $"X-User-{scheme}";

    public static string Serialize(IEnumerable<Claim> claims) =>
        string.Join(';', claims.Select(claim => $"{claim.Type}={claim.Value}").DefaultIfEmpty("-"));

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(HeaderFor(Scheme.Name), out var user))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        var claims = user.ToString().Split(';')
            .Where(part => part != "-")
            .Select(part => part.Split('=', 2))
            .Select(pair => new Claim(pair[0], pair[1]));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name)));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties) => RejectAsync(401);

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties) => RejectAsync(403);

    private Task RejectAsync(int statusCode)
    {
        Response.StatusCode = statusCode;
        Response.Headers[RejectedHeader] = $"{statusCode}";
        return Task.CompletedTask;
    }
}
