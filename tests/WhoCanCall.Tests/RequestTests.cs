using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall.Tests;

/// <summary>Checking the matrix with real requests. Profiles: Anonymous and Admin, unless a test needs others.</summary>
public sealed class RequestTests
{
    [Fact]
    public async Task Matching_application_passes()
    {
        await using var app = await StartAsync(web =>
        {
            web.MapGet("/open", () => "").AllowAnonymous();
            web.MapGet("/items/{id:int}", (int id) => id == 1 ? Results.Ok() : Results.NotFound())
                .RequireAuthorization(policy => policy.RequireRole("Admin"));
            web.MapPost("/items", (Item item) => Results.Conflict(item)).RequireAuthorization();
        });

        await CheckAsync(app, requests => requests
            .Get("/open?x=1")
            .Get("/items/1")
            .Get("/items/2")
            .Send(HttpMethod.Post, "/items", () => new StringContent("""{"name":"a"}""", null, "application/json")));
    }

    [Fact]
    public async Task Missing_authorization_middleware_is_noticed()
    {
        await using var app = await StartAsync(
            web => web.MapGet("/", () => "").WithMetadata(new AuthorizeAttribute { Roles = "Boss" }),
            pretendAuthorized: true);

        Assert.Equal(
            "The matrix is not confirmed for 1 of 1 requests:\n\nGET / -> /\n"
            + "  Anonymous: 401 in the matrix, HTTP 200 in reality\n"
            + "  Admin: 403 in the matrix, HTTP 200 in reality\n",
            await FailAsync(app, requests => requests.Get("/")));
    }

    [Theory]
    [InlineData(302)]
    [InlineData(405)]
    [InlineData(415)]
    [InlineData(429)]
    [InlineData(500)]
    public async Task Unclear_answer_does_not_confirm_access(int statusCode)
    {
        await using var app = await StartAsync(web => web.MapGet("/", () => Results.StatusCode(statusCode)));

        Assert.Contains(
            $"  Admin: OK in the matrix, HTTP {statusCode}, which does not say who has access\n",
            await FailAsync(app, requests => requests.Get("/")));
    }

    [Fact]
    public async Task Response_can_be_explained()
    {
        await using var app = await StartAsync(web => web.MapGet("/", (HttpContext context) =>
            context.User.Identity?.IsAuthenticated == true ? Results.Ok() : Results.Redirect("/login")).AllowAnonymous());

        var error = await FailAsync(app, requests => requests.Get("/").ReadResponse(response =>
            response.StatusCode == HttpStatusCode.Redirect ? Access.Unauthorized : null));

        Assert.EndsWith("  Anonymous: OK in the matrix, HTTP 302 in reality\n", error);
    }

    [Fact]
    public async Task Followed_redirect_does_not_confirm_access()
    {
        await using var app = await StartAsync(web =>
        {
            web.MapGet("/", () => Results.Redirect("/login"));
            web.MapGet("/login", () => "");
        });
        using var client = new HttpClient(new FollowRedirects(app.GetTestServer().CreateHandler())) { BaseAddress = new("http://localhost") };

        var error = await Assert.ThrowsAsync<AccessMatrixException>(() => AccessMatrix.For(app.Services)
            .Anonymous().AssertMatchesRequestsAsync(client, requests => requests.Get("/")));

        Assert.Contains("HTTP 200 after a redirect", error.Message);
    }

    [Fact]
    public async Task Unknown_results_are_skipped_but_not_all_of_them()
    {
        await using var app = await StartAsync(web => web.MapGet("/", () => "").RequireAuthorization(
            policy => policy.RequireAuthenticatedUser().RequireAssertion(_ => false)));

        await CheckAsync(app, requests => requests.Get("/"));

        var error = await Assert.ThrowsAsync<AccessMatrixException>(() => AccessMatrix.For(app.Services)
            .Role("Admin").AssertMatchesRequestsAsync(app.GetTestClient(), requests => requests.Get("/")));
        Assert.Contains("Every result is ?", error.Message);
    }

    [Fact]
    public async Task Address_is_routed_like_in_the_application()
    {
        var literal = "/items/public"; // A constant would make the analyzer report a conflict that routing resolves.
        await using var app = await StartAsync(web =>
        {
            web.MapGet("/items/{id:int}", (int id) => "").RequireAuthorization();
            web.MapGet("/items/{name}", (string name) => "").RequireAuthorization(policy => policy.RequireRole("Boss"));
            web.MapGet("/items/public", () => "").AllowAnonymous();
            web.Map(literal, () => "").RequireAuthorization();
            web.MapGet("/{**rest}", (string rest) => "").AllowAnonymous();
        });

        await CheckAsync(app, requests => requests
            .Get("/items/1").Get("/items/a%20b").Get("/items/public").Get("/other/1").Send(HttpMethod.Delete, "/items/public"));
    }

    [Fact]
    public async Task Excluded_endpoint_still_answers_its_address()
    {
        await using var app = await StartAsync(web =>
        {
            web.MapGet("/items/public", () => "").AllowAnonymous();
            web.MapGet("/items/{name}", (string name) => "").AllowAnonymous();
        });

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => AccessMatrix.For(app.Services)
            .Anonymous().Exclude("/items/public")
            .AssertMatchesRequestsAsync(app.GetTestClient(), requests => requests.Get("/items/public")));

        Assert.Equal("No endpoint in the matrix answers GET /items/public.", error.Message);
    }

    [Fact]
    public async Task Exclude_chooses_between_equal_endpoints()
    {
        await using var app = await StartAsync(web =>
        {
            web.MapGet("/a", () => "").RequireHost("localhost");
            web.MapGet("/a", () => "").RequireHost("other.test");
        });

        await AccessMatrix.For(app.Services)
            .Anonymous().Exclude(endpoint => EndpointReader.GetLabel(endpoint).Contains("other.test"))
            .AssertMatchesRequestsAsync(app.GetTestClient(), requests => requests.Get("/a"));
    }

    [Fact]
    public async Task Differences_use_the_labels_of_the_matrix()
    {
        await using var app = await StartAsync(web => web.MapGet("/", () => Results.StatusCode(500)));

        var error = await Assert.ThrowsAsync<AccessMatrixException>(() => AccessMatrix.For(app.Services)
            .Anonymous().Label(_ => "/ (v2)")
            .AssertMatchesRequestsAsync(app.GetTestClient(), requests => requests.Get("/")));

        Assert.Contains("GET / -> / (v2)\n", error.Message);
    }

    [Fact]
    public async Task Mistakes_in_the_test_are_explained()
    {
        await using var app = await StartAsync(web =>
        {
            web.MapGet("/a", () => "").RequireHost("one.test");
            web.MapGet("/a", () => "").RequireHost("two.test");
            web.MapGet("/b", () => "");
        });

        Assert.Equal("No endpoint in the matrix answers POST /b.", await MisuseAsync(app, r => r.Send(HttpMethod.Post, "/b")));
        Assert.StartsWith("2 endpoints can answer GET /a.", await MisuseAsync(app, r => r.Get("/a")));
        Assert.StartsWith("Add at least one request", await MisuseAsync(app, _ => { }));
        await Assert.ThrowsAsync<ArgumentException>(() => CheckAsync(app, r => r.Get("https://example.com/b")));
        await Assert.ThrowsAsync<ArgumentException>(() => CheckAsync(app, r => r.Get("//example.com/b")));

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => AccessMatrix.For(app.Services)
            .Role("Admin").AssertMatchesRequestsAsync(app.GetTestClient(), requests => requests.Get("/b")));
        Assert.StartsWith("Say how the profile 'Admin' signs in", error.Message);
    }

    private static Task CheckAsync(WebApplication app, Action<AccessRequestsBuilder> configure) =>
        AccessMatrix.For(app.Services).Anonymous().Role("Admin").AssertMatchesRequestsAsync(app.GetTestClient(), requests =>
        {
            requests.SignIn((request, profile) =>
                request.Headers.Add(HeaderAuthHandler.Header, string.Join(",", profile.Claims.Select(claim => claim.Value))));
            configure(requests);
        });

    private static async Task<string> FailAsync(WebApplication app, Action<AccessRequestsBuilder> configure) =>
        (await Assert.ThrowsAsync<AccessMatrixException>(() => CheckAsync(app, configure))).Message;

    private static async Task<string> MisuseAsync(WebApplication app, Action<AccessRequestsBuilder> configure) =>
        (await Assert.ThrowsAsync<InvalidOperationException>(() => CheckAsync(app, configure))).Message;

    private static Task<WebApplication> StartAsync(Action<WebApplication> map, bool pretendAuthorized = false) =>
        MatrixTestApp.StartAsync(
            web =>
            {
                if (pretendAuthorized)
                {
                    // ASP.NET Core adds the middleware by itself, so the endpoint has to run before it.
                    web.Use((HttpContext context, RequestDelegate _) => context.GetEndpoint()!.RequestDelegate!(context));
                    web.UseAuthorization();
                }

                map(web);
            },
            services => services.AddAuthentication(HeaderAuthHandler.Name)
                .AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions, HeaderAuthHandler>(
                    HeaderAuthHandler.Name, null));

    private sealed record Item(string Name);

    private sealed class FollowRedirects(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = await base.SendAsync(request, cancellationToken);
            return response.Headers.Location is { } location
                ? await base.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(request.RequestUri!, location)), cancellationToken)
                : response;
        }
    }
}
