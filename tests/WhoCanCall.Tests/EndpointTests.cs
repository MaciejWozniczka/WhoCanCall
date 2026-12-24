using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall.Tests;

/// <summary>Labels, exclusions and the rule that every endpoint needs a decision.</summary>
public sealed class EndpointTests
{
    // Not a constant, because an analyzer rejects two literal routes that are the same.
    private static readonly string Orders = "/orders";

    [Fact]
    public async Task Host_is_part_of_the_label()
    {
        var labels = await GetLabelsAsync(app =>
        {
            app.MapGet("/", () => "").RequireHost("b.example", "a.example");
            app.MapGet("/", () => "");
        });

        Assert.Equal(["/", "/ [host: a.example, b.example]"], labels);
    }

    [Fact]
    public async Task Display_name_separates_endpoints_with_the_same_path()
    {
        var labels = await GetLabelsAsync(app =>
        {
            app.MapGet(Orders, () => "").WithDisplayName("v1");
            app.MapGet(Orders, () => "").WithDisplayName("v2");
        });

        Assert.Equal(["/orders [v1]", "/orders [v2]"], labels);
    }

    [Fact]
    public async Task Endpoints_that_look_the_same_need_a_label()
    {
        await using var app = await MatrixTestApp.StartAsync(app =>
        {
            app.MapGet(Orders, () => "").WithMetadata("1");
            app.MapGet(Orders, () => "").WithMetadata("2");
        });
        var matrix = AccessMatrix.For(app.Services).Anonymous();

        var error = await Assert.ThrowsAsync<AccessMatrixException>(matrix.BuildAsync);
        Assert.Contains(".Label(", error.Message);

        var labeled = await matrix.Label(endpoint => $"/orders v{endpoint.Metadata.GetMetadata<string>()}").BuildAsync();
        Assert.Equal(["/orders v1", "/orders v2"], labeled.Rows.Select(row => row.Label));
    }

    [Fact]
    public async Task Endpoint_with_two_methods_has_two_rows()
    {
        await using var app = await MatrixTestApp.StartAsync(app => app.MapMethods("/", ["PUT", "PATCH"], () => ""));

        var matrix = await AccessMatrix.For(app.Services).Anonymous().BuildAsync();

        Assert.Equal(["PATCH", "PUT"], matrix.Rows.Select(row => row.Method));
    }

    [Theory]
    [InlineData("/health")]
    [InlineData("health/")]
    [InlineData("/Health")]
    public async Task Exclude_by_path_matches_the_whole_template(string path)
    {
        var labels = await GetLabelsAsync(MapHealth, matrix => matrix.Exclude(path));

        Assert.Equal(["/health/details"], labels);
    }

    [Fact]
    public async Task Exclude_by_predicate()
    {
        var labels = await GetLabelsAsync(
            MapHealth, matrix => matrix.Exclude(endpoint => endpoint.RoutePattern.RawText!.StartsWith("/health/", StringComparison.Ordinal)));

        Assert.Equal(["/health"], labels);
    }

    [Fact]
    public async Task Application_without_endpoints_is_an_error()
    {
        await using var app = await MatrixTestApp.StartAsync(_ => { });

        await Assert.ThrowsAsync<InvalidOperationException>(AccessMatrix.For(app.Services).Anonymous().BuildAsync);
    }

    [Fact]
    public async Task Undecided_endpoints_are_all_listed()
    {
        await using var app = await MatrixTestApp.StartAsync(app =>
        {
            app.MapGet("/a", () => "");
            app.MapPost("/b", () => "");
            app.MapGet("/closed", () => "").RequireAuthorization();
            app.MapGet("/open", () => "").AllowAnonymous();
        });
        var matrix = AccessMatrix.For(app.Services);

        var error = await Assert.ThrowsAsync<AccessMatrixException>(() => matrix.AssertEveryEndpointIsDecidedAsync());
        Assert.Equal(
            """
            Endpoints without an access decision: 2

              GET /a
              POST /b

            Add [Authorize] or [AllowAnonymous], or leave the endpoint out with .Exclude(...).
            """.ReplaceLineEndings("\n"),
            error.Message);

        await matrix.Exclude("/a").Exclude("/b").AssertEveryEndpointIsDecidedAsync(strict: true);
    }

    [Theory]
    [MemberData(nameof(Decisions))]
    public async Task Decision_is_recognized(
        string _, AccessDecision expected, Action<WebApplication> map, Action<IServiceCollection> configure)
    {
        await using var app = await MatrixTestApp.StartAsync(map, configure);
        var matrix = AccessMatrix.For(app.Services).Anonymous();

        Assert.Equal(expected, Assert.Single((await matrix.BuildAsync()).Rows).Decision);
        await AssertThrowsIfAsync(expected == AccessDecision.None, () => matrix.AssertEveryEndpointIsDecidedAsync());
        await AssertThrowsIfAsync(
            expected != AccessDecision.Explicit, () => matrix.AssertEveryEndpointIsDecidedAsync(strict: true));
    }

    public static TheoryData<string, AccessDecision, Action<WebApplication>, Action<IServiceCollection>> Decisions
    {
        get
        {
            var policy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
            Action<IServiceCollection> nothing = _ => { };
            Action<IServiceCollection> fallback = services => services.AddAuthorizationBuilder().SetFallbackPolicy(policy);

            return new()
            {
                { "nothing", AccessDecision.None, app => app.MapGet("/", () => ""), nothing },
                { "policy object", AccessDecision.Explicit, app => app.MapGet("/", () => "").RequireAuthorization(policy), nothing },
                { "group", AccessDecision.Explicit, app => app.MapGroup("/x").RequireAuthorization().MapGet("/", () => ""), nothing },
                { "fallback policy", AccessDecision.Global, app => app.MapGet("/", () => ""), fallback },
                { "short circuit", AccessDecision.None, app => app.MapGet("/", () => "").ShortCircuit(), fallback },
                {
                    "ignored policy object", AccessDecision.None,
                    app => app.MapGet("/", () => "").WithMetadata(policy).ShortCircuit(), nothing
                },
                {
                    "global filter", AccessDecision.Global, app => app.MapControllers(),
                    services => AddController<PlainController>(services, options => options.Filters.Add(new AuthorizeFilter()))
                },
                {
                    "action filter", AccessDecision.Explicit, app => app.MapControllers(),
                    services => AddController<FilteredController>(services)
                },
            };
        }
    }

    private static void AddController<TController>(IServiceCollection services, Action<MvcOptions>? configure = null) =>
        services.AddControllers(options => configure?.Invoke(options)).UseOnly<TController>();

    private static Task AssertThrowsIfAsync(bool shouldThrow, Func<Task> action) =>
        shouldThrow ? Assert.ThrowsAsync<AccessMatrixException>(action) : action();

    private static void MapHealth(WebApplication app)
    {
        app.MapGet("/health", () => "");
        app.MapGet("/health/details", () => "");
    }

    private static async Task<IEnumerable<string>> GetLabelsAsync(
        Action<WebApplication> map, Func<AccessMatrixBuilder, AccessMatrixBuilder>? configure = null)
    {
        await using var app = await MatrixTestApp.StartAsync(map);
        var builder = AccessMatrix.For(app.Services).Anonymous();
        var matrix = await (configure?.Invoke(builder) ?? builder).BuildAsync();
        return matrix.Rows.Select(row => row.Label);
    }
}

[Route("filtered")]
[TypeFilter(typeof(AuthorizeFilter))]
public sealed class FilteredController : ControllerBase
{
    [HttpGet]
    public IActionResult Get() => Ok();
}
