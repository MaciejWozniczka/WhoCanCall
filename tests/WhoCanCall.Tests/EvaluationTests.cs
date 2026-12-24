using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall.Tests;

/// <summary>Small applications for cases that the sample does not have. Order of results: Anonymous, User, Admin.</summary>
public sealed class EvaluationTests
{
    [Fact]
    public async Task Assertion_gives_unknown_unless_a_known_requirement_fails()
    {
        var results = await EvaluateAsync(app => app.MapGet("/", () => "").RequireAuthorization(
            policy => policy.RequireRole("Admin").RequireAssertion(_ => true)));

        Assert.Equal([Access.Unauthorized, Access.Forbidden, Access.Unknown], results);
    }

    [Fact]
    public async Task Requirement_from_attribute_gives_unknown()
    {
        var results = await EvaluateAsync(app => app.MapGet("/", [CustomRequirement] () => ""));

        Assert.Equal([Access.Unknown, Access.Unknown, Access.Unknown], results);
    }

    [Fact]
    public async Task Fallback_policy_applies_only_without_other_metadata()
    {
        static void Configure(IServiceCollection services) => services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireRole("Admin").Build());

        var plain = await EvaluateAsync(app => app.MapGet("/", () => ""), Configure);
        var authorized = await EvaluateAsync(app => app.MapGet("/", [Authorize] () => ""), Configure);

        Assert.Equal([Access.Unauthorized, Access.Forbidden, Access.Allowed], plain);
        Assert.Equal([Access.Unauthorized, Access.Allowed, Access.Allowed], authorized);
    }

    [Fact]
    public async Task Missing_policy_gives_unknown_with_reason()
    {
        var row = await BuildRowAsync(app => app.MapGet("/", () => "").RequireAuthorization("Missing"));

        Assert.All(row.Results, result => Assert.Equal(Access.Unknown, result));
        Assert.Equal(["missing policy Missing"], row.UnknownReasons);
    }

    [Theory]
    [InlineData(typeof(SuperAdminHandler))]
    [InlineData(typeof(RoleOverrideHandler))]
    public async Task Handler_that_can_change_built_in_requirements_gives_unknown(Type handler)
    {
        var results = await EvaluateAsync(
            app => app.MapGet("/", [Authorize(Roles = "Admin")] () => ""),
            services => services.AddSingleton(typeof(IAuthorizationHandler), handler));

        Assert.Equal([Access.Unknown, Access.Unknown, Access.Unknown], results);
    }

    [Fact]
    public async Task Replaced_authorization_evaluator_gives_unknown()
    {
        var row = await BuildRowAsync(
            app => app.MapGet("/", [Authorize] () => ""),
            services => services.AddSingleton<IAuthorizationEvaluator, AlwaysFailEvaluator>());

        Assert.All(row.Results, result => Assert.Equal(Access.Unknown, result));
        Assert.Equal([nameof(AlwaysFailEvaluator)], row.UnknownReasons);
    }

    [Fact]
    public async Task Policy_with_default_scheme_is_evaluated_normally()
    {
        var results = await EvaluateAsync(
            app => app.MapGet("/", [Authorize(AuthenticationSchemes = "Main", Roles = "Admin")] () => ""), AddSchemes);

        Assert.Equal([Access.Unauthorized, Access.Forbidden, Access.Allowed], results);
    }

    [Theory]
    [InlineData("Other")]
    [InlineData("Main,Other")]
    public async Task Policy_with_other_scheme_is_unknown_for_signed_in_users(string schemes)
    {
        var results = await EvaluateAsync(
            app => app.MapGet("/", () => "").RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = schemes }),
            AddSchemes);

        Assert.Equal([Access.Unauthorized, Access.Unknown, Access.Unknown], results);
    }

    private static void AddSchemes(IServiceCollection services) =>
        services.AddAuthentication().AddCookie("Other");

    [Fact]
    public async Task Global_authorize_filter_is_evaluated()
    {
        var results = await EvaluateAsync(MapFilterController, services => AddFilterController(services, new AuthorizeFilter()));

        Assert.Equal([Access.Unauthorized, Access.Allowed, Access.Allowed], results);
    }

    [Fact]
    public async Task Custom_authorization_filter_never_gives_allowed()
    {
        var results = await EvaluateAsync(
            MapFilterController, services => AddFilterController(services, new TypeFilterAttribute(typeof(RejectingFilter))));

        Assert.Equal([Access.Unknown, Access.Unknown, Access.Unknown], results);
    }

    [Fact]
    public async Task Application_without_authorization_services_does_not_fail()
    {
        await using var services = new ServiceCollection()
            .AddSingleton<Microsoft.AspNetCore.Routing.EndpointDataSource>(new Microsoft.AspNetCore.Routing.DefaultEndpointDataSource(
                CreateEndpoint("/open"), CreateEndpoint("/closed", new AuthorizeAttribute())))
            .BuildServiceProvider();

        var matrix = await AccessMatrix.For(services).Role("Admin").BuildAsync();

        Assert.Equal("Endpoint     Admin\nANY /closed  ?      (unknown: no authorization services)\nANY /open    OK     (no decision)\n", matrix.ToText());
    }

    [Fact]
    public async Task Changes_made_by_a_handler_do_not_reach_other_endpoints()
    {
        await using var app = await MatrixTestApp.StartAsync(web =>
        {
            web.MapGet("/a", () => "").RequireAuthorization(policy => policy.RequireAssertion(context =>
            {
                context.User.AddIdentity(new([new(System.Security.Claims.ClaimTypes.Role, "Admin")], "Test"));
                return true;
            }));
            web.MapGet("/b", () => "").RequireAuthorization(policy => policy.RequireRole("Admin"));
        });

        var matrix = await AccessMatrix.For(app.Services).Anonymous().Role("User").EvaluateAssertions().BuildAsync();

        Assert.Equal([Access.Allowed, Access.Allowed], matrix.Rows[0].Results);
        Assert.Equal([Access.Unauthorized, Access.Forbidden], matrix.Rows[1].Results);
    }

    [Fact]
    public async Task Unregistered_scheme_in_a_profile_is_an_error()
    {
        await using var app = await MatrixTestApp.StartAsync(web => web.MapGet("/", () => ""));

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => AccessMatrix.For(app.Services).Profile("Partner", profile => profile.WithScheme("Typo")).BuildAsync());

        Assert.Equal("The profile 'Partner' uses the authentication scheme 'Typo', which is not registered.", exception.Message);
    }

    [Fact]
    public async Task Conventional_routes_show_controller_and_action()
    {
        var row = await BuildRowAsync(
            app => app.MapControllerRoute("default", "{controller=Home}/{action=Index}/{id?}"),
            services => services.AddControllers().UseOnly<ConventionalController>());

        Assert.Equal("/Conventional/Show/{id?}", row.Label);
    }

    [Fact]
    public async Task All_reasons_are_listed_once_and_sorted()
    {
        var row = await BuildRowAsync(app => app.MapGet("/", [CustomRequirement] () => "").RequireAuthorization(
            policy => policy.RequireAssertion(_ => true).RequireAssertion(_ => false)));

        Assert.Equal(["CustomRequirementAttribute", "RequireAssertion"], row.UnknownReasons);
    }

    [Fact]
    public async Task Invalid_profiles_are_rejected()
    {
        await using var services = new ServiceCollection().BuildServiceProvider();

        Assert.Throws<ArgumentException>(() => AccessMatrix.For(services).Role(" "));
        Assert.Throws<ArgumentException>(() => AccessMatrix.For(services).Roles());
        Assert.Throws<ArgumentException>(() => AccessMatrix.For(services).Profile(" ", _ => { }));
        Assert.Throws<ArgumentException>(() => AccessMatrix.For(services).Profile("X", profile => profile.WithClaim("a", "")));
        Assert.Throws<ArgumentException>(() => AccessMatrix.For(services).Role("Admin").Role("Admin"));
        Assert.Throws<ArgumentException>(() => AccessMatrix.For(services).Profile("X", profile => profile.WithScopes("a b")));
        Assert.Throws<ArgumentException>(() => AccessMatrix.For(services).Profile("X", profile => profile.WithScopes()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => AccessMatrix.For(services).BuildAsync());
    }

    private static async Task<IReadOnlyList<Access>> EvaluateAsync(
        Action<WebApplication> map, Action<IServiceCollection>? configure = null) =>
        (await BuildRowAsync(map, configure)).Results;

    private static async Task<AccessRow> BuildRowAsync(
        Action<WebApplication> map, Action<IServiceCollection>? configure = null)
    {
        await using var app = await MatrixTestApp.StartAsync(map, configure);
        var matrix = await AccessMatrix.For(app.Services).Anonymous().Role("User").Role("Admin").BuildAsync();
        return Assert.Single(matrix.Rows);
    }

    private static void MapFilterController(WebApplication app) => app.MapControllers();

    private static void AddFilterController(IServiceCollection services, IFilterMetadata filter) =>
        services.AddControllers(options => options.Filters.Add(filter)).UseOnly<PlainController>();

    private static Microsoft.AspNetCore.Routing.RouteEndpoint CreateEndpoint(string path, params object[] metadata) => new(
        _ => Task.CompletedTask, Microsoft.AspNetCore.Routing.Patterns.RoutePatternFactory.Parse(path), 0,
        new EndpointMetadataCollection(metadata), path);

    [AttributeUsage(AttributeTargets.Method)]
    private sealed class CustomRequirementAttribute : Attribute, IAuthorizationRequirementData, IAuthorizationRequirement
    {
        public IEnumerable<IAuthorizationRequirement> GetRequirements() => [this];
    }

    private sealed class SuperAdminHandler : IAuthorizationHandler
    {
        public Task HandleAsync(AuthorizationHandlerContext context) => Task.CompletedTask;
    }

    private sealed class RoleOverrideHandler : AuthorizationHandler<RolesAuthorizationRequirement>
    {
        protected override Task HandleRequirementAsync(
            AuthorizationHandlerContext context, RolesAuthorizationRequirement requirement) => Task.CompletedTask;
    }

    private sealed class AlwaysFailEvaluator : IAuthorizationEvaluator
    {
        public AuthorizationResult Evaluate(AuthorizationHandlerContext context) => AuthorizationResult.Failed();
    }

    private sealed class RejectingFilter : IAuthorizationFilter
    {
        public void OnAuthorization(AuthorizationFilterContext context) => context.Result = new ForbidResult();
    }
}

[Route("plain")]
public sealed class PlainController : ControllerBase
{
    [HttpGet]
    public IActionResult Get() => Ok();
}

public sealed class ConventionalController : ControllerBase
{
    public IActionResult Show() => Ok();
}
