using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit.Abstractions;

namespace WhoCanCall.Tests;

public sealed class SampleApiTests(ITestOutputHelper output)
{
    private const string StaticFileFallback = "/{**path:file}";

    [Fact]
    public async Task Matrix_contains_controllers_and_minimal_api()
    {
        await using var factory = new SampleFactory();

        var text = (await BuildAsync(factory)).ToText();
        output.WriteLine(text);

        var expected = """
            Endpoint                 Anonymous  Authenticated  User  Admin  User+Admin
            GET    /health           OK         OK             OK    OK     OK
            GET    /orders           401        OK             OK    OK     OK
            POST   /orders           401        403            403   403    OK
            GET    /orders/public    OK         OK             OK    OK     OK
            DELETE /orders/{id:int}  401        403            403   OK     OK
            GET    /orders/{id:int}  401        403            OK    OK     OK
            POST   /payments         401        403            ?     ?      ?           (unknown: BusinessHoursRequirement)
            GET    /users            401        OK             OK    OK     OK
            DELETE /users/{id:int}   401        403            403   OK     OK
            GET    /version          OK         OK             OK    OK     OK          (no decision)

            """.ReplaceLineEndings("\n");
#if NET9_0_OR_GREATER
        expected += "GET    /{**path:file}    OK         OK             OK    OK     OK          (no decision)\n"
            + "HEAD   /{**path:file}    OK         OK             OK    OK     OK          (no decision)\n"
            + "[static files]           OK         OK             OK    OK     OK          (no decision)\n";
#endif
        Assert.Equal(expected, text);
    }

    [Fact]
    public async Task Every_certain_result_matches_a_real_request()
    {
        await using var factory = new SampleFactory();
        using var client = factory.CreateClient();
        var matrix = await BuildAsync(factory);
        var mismatches = new List<string>();
        var compared = 0;

        // The static file fallback only matches files added after startup, so there is no URL to call.
        foreach (var row in matrix.Rows.Where(row => row.Label != StaticFileFallback))
        {
            for (var i = 0; i < matrix.Profiles.Count; i++)
            {
                if (row.Results[i] == Access.Unknown)
                {
                    continue;
                }

                var profile = matrix.Profiles[i];
                using var request = new HttpRequestMessage(new HttpMethod(row.Method), row.Label.Replace("{id:int}", "1"));
                if (profile.IsAuthenticated)
                {
                    request.Headers.Add(HeaderAuthHandler.Header, string.Join(",", profile.Claims.Select(claim => claim.Value).DefaultIfEmpty("-")));
                }

                using var response = await client.SendAsync(request);
                var actual = (int)response.StatusCode switch
                {
                    401 => Access.Unauthorized,
                    403 => Access.Forbidden,
                    >= 200 and < 300 => Access.Allowed,
                    _ => Access.Unknown,
                };
                compared++;

                if (actual != row.Results[i])
                {
                    mismatches.Add($"{row.Method} {row.Label} {profile.Name}: matrix {row.Results[i]}, HTTP {(int)response.StatusCode}");
                }
            }
        }

        output.WriteLine($"Compared {compared} results.");
        Assert.Empty(mismatches);
        Assert.True(compared >= 47);
    }

#if NET9_0_OR_GREATER
    [Fact]
    public async Task Static_assets_are_recognized_by_descriptor()
    {
        await using var factory = new SampleFactory();

        var assets = (await BuildAsync(factory)).Rows.Where(row => row.IsStaticAsset).ToList();

        Assert.Contains(assets, row => row is { Method: "GET", Label: "/css/site.css" });
        Assert.Contains(assets, row => row is { Method: "HEAD", Label: "/index.html" });
    }

    [Fact]
    public async Task Undecided_static_files_are_reported_once()
    {
        await using var factory = new SampleFactory();

        var error = await Assert.ThrowsAsync<AccessMatrixException>(
            () => AccessMatrix.For(factory.Services).AssertEveryEndpointIsDecidedAsync());

        Assert.StartsWith(
            "Endpoints without an access decision: 4\n\n  [static files]\n  GET /version\n", error.Message);
    }

    [Fact]
    public async Task Static_file_fallback_can_be_switched_off_by_the_application()
    {
        await using var factory = new SampleFactory();
        await using var configured = factory.WithWebHostBuilder(
            builder => builder.UseSetting("DisableStaticAssetNotFoundRuntimeFallback", "true"));

        Assert.Contains((await BuildAsync(factory)).Rows, row => row.Label == StaticFileFallback && !row.IsStaticAsset);
        Assert.DoesNotContain((await BuildAsync(configured)).Rows, row => row.Label == StaticFileFallback);
    }
#endif

    private static Task<AccessMatrixResult> BuildAsync(WebApplicationFactory<Program> factory) =>
        AccessMatrix.For(factory.Services)
            .Anonymous()
            .Authenticated()
            .Role("User")
            .Role("Admin")
            .Roles("User", "Admin")
            .BuildAsync();

    private sealed class SampleFactory : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder) => builder
            .ConfigureTestServices(services => services
                .AddAuthentication(HeaderAuthHandler.Scheme)
                .AddScheme<AuthenticationSchemeOptions, HeaderAuthHandler>(HeaderAuthHandler.Scheme, null));
    }

    /// <summary>Test only: signs in anyone who sends the header with a list of roles.</summary>
    private sealed class HeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        public new const string Scheme = "Test";
        public const string Header = "X-Test-Roles";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue(Header, out var roles))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            var claims = roles.ToString().Split(',').Select(role => new Claim(ClaimTypes.Role, role));
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme)));
        }
    }
}
