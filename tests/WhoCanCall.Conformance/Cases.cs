using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall.Conformance;

/// <summary>
/// The cases of the conformance test plan, §5. Columns: Anonymous, Authenticated, User, Admin, User+Admin.
/// </summary>
internal static class Cases
{
    private const string Open = "OK OK OK OK OK";
    private const string SignedIn = "401 OK OK OK OK";
    private const string AdminRole = "401 403 403 OK OK";
    private const string UserRole = "401 403 OK 403 OK";
    private const string BothRoles = "401 403 403 403 OK";
    private const string Nobody = "401 403 403 403 403";
    private const string Unknown = "? ? ? ? ?";
    private const string UnknownSignedIn = "401 ? ? ? ?";
    private const string Broken = "500 500 500 500 500";
    private const string Raw403 = "raw403 raw403 raw403 raw403 raw403";

    private static readonly bool IsNet11 = Environment.Version.Major >= 11;

    private static readonly AuthorizationPolicy AdminPolicy = Policy(policy => policy.RequireRole("Admin"));
    private static readonly AuthorizationPolicy SignedInPolicy = Policy(policy => policy.RequireAuthenticatedUser());

    private static readonly (string, string) SignedInWithAlt =
        (TestAuthHandler.HeaderFor(TestAuthHandler.Alt), $"{ClaimTypes.Role}=Admin");

    public static IReadOnlyList<ConformanceCase> All { get; } =
    [
        // 5.1 Anonymous, signed in and roles
        Minimal("A1", Open),
        Minimal("A2", SignedIn, new AuthorizeAttribute()),
        Minimal("A3", Open, new AllowAnonymousAttribute()),
        new("A4", Open) { Controller = typeof(AnonymousWithAdminActionController) },
        new("A5", Open)
        {
            Map = app => app.MapGroup("/group").RequireAuthorization().MapGet("/item", UserCode.Endpoint).AllowAnonymous(),
        },
        Minimal("R1", AdminRole, Roles("Admin")),
        Minimal("R2", "401 403 OK OK OK", Roles("User, Admin")),
        new("R3", BothRoles) { Controller = typeof(UserWithAdminActionController) },
        Minimal("R4", Nobody, Roles("admin")),

        // 5.2 Policies, DefaultPolicy and FallbackPolicy
        Minimal("P1", AdminRole, new AuthorizeAttribute("AdminOnly")),
        Minimal("P2", $"{Nobody} OK", Policy(policy => policy.RequireClaim("dept", "hr"))) with
        {
            ExtraProfile = profile => profile.WithClaim("dept", "hr"),
        },
        Minimal("P2b", $"{Nobody} 403", Policy(policy => policy.RequireClaim("dept", "hr"))) with
        {
            ExtraProfile = profile => profile.WithClaim("dept", "sales"),
        },
        Minimal("P3", $"{Nobody} OK", Policy(policy => policy.RequireUserName("alice"))) with
        {
            ExtraProfile = profile => profile.WithUserName("alice"),
        },
        Minimal("P4", AdminRole, AdminPolicy),
        Minimal("P5", AdminRole, new AuthorizeAttribute(), AdminPolicy) with
        {
            Services = Default(Policy(policy => policy.RequireClaim("dept"))),
        },
        Minimal("P6", BothRoles, new AuthorizeAttribute("AdminOnly") { Roles = "User" }),
        Minimal("P7", UserRole, new AuthorizeAttribute("dynamic")) with
        {
            Services = services => services.AddSingleton<IAuthorizationPolicyProvider, DynamicPolicyProvider>(),
        },
        Minimal("DP1", AdminRole, new AuthorizeAttribute()) with { Services = Default(AdminPolicy) },
        Minimal("DP2", "401 403 OK OK OK", Roles("User, Admin")) with { Services = Default(AdminPolicy) },
        Minimal("DP3", BothRoles, new AuthorizeAttribute(), Roles("User")) with { Services = Default(AdminPolicy) },
        Minimal("FB1", SignedIn) with { Services = Fallback(SignedInPolicy) },
        Minimal("FB2", Open, new AllowAnonymousAttribute()) with { Services = Fallback(SignedInPolicy) },
        new("FB3", SignedIn) { Controller = typeof(PlainController), Services = Fallback(SignedInPolicy) },
        new("FB4", Open)
        {
            Map = app => app.MapGet("/", UserCode.Endpoint).ShortCircuit(),
            Services = Fallback(SignedInPolicy),
        },
        IgnoredBeforeNet11("FB5", AdminPolicy),
        IgnoredBeforeNet11("FB6", new AdminRequirementAttribute()),

        // 5.3 IAuthorizationRequirementData
        Flagged("Q1", Unknown, "OK OK OK OK OK", new FlagAttribute()),
        Minimal("Q2", AdminRole, new AdminRequirementAttribute()),
        Flagged("Q3", UnknownSignedIn, SignedIn, new AuthorizeAttribute(), new FlagAttribute()),
        Flagged("Q4", UnknownSignedIn, SignedIn, new AuthorizeWithFlagAttribute()),
        Flagged("Q5", "401 403 403 ? ?", AdminRole, new AuthorizeAttribute("AdminOnly"), new FlagAttribute()),
        Minimal("Q6", Open, new AllowAnonymousAttribute(), new FlagAttribute()),
        Flagged("Q7", UnknownSignedIn, SignedIn, new FlagAttribute()) with
        {
            Services = services =>
            {
                services.AddSingleton<IAuthorizationHandler, FlagHandler>();
                Fallback(SignedInPolicy)(services);
            },
        },

        // 5.4 Assertions, custom requirements and handlers
        Flagged("U1", Unknown, Open, Policy(policy => policy.RequireAssertion(UserCode.HasFlag))) with
        {
            Reasons = "RequireAssertion",
        },
        Flagged("U2", UnknownSignedIn, SignedIn,
            Policy(policy => policy.RequireAuthenticatedUser().RequireAssertion(UserCode.HasFlag))) with
        {
            Reasons = "RequireAssertion",
        },
        Flagged("U3", "401 403 403 ? ?", AdminRole,
            Policy(policy => policy.RequireRole("Admin").RequireAssertion(UserCode.HasFlag))) with
        {
            Reasons = "RequireAssertion",
        },
        Minimal("U4", Unknown, Policy(policy => policy.RequireAssertion(_ => true))) with
        {
            Actual = Open,
            Reasons = "RequireAssertion",
            Conservative = "The library does not run assertions, so it cannot know that this one is constant.",
        },
        Flagged("U5", Unknown, Open, Policy(policy => policy.AddRequirements(new FlagRequirement()))),
        Minimal("U6", Unknown, Policy(policy => policy.AddRequirements(new OrphanRequirement()))) with
        {
            Actual = Nobody,
            Reasons = "OrphanRequirement",
            Conservative = "Without a handler the application always rejects.",
        },
        Flagged("U7", Unknown, Open, Policy(policy => policy.AddRequirements(new DerivedRolesRequirement()))) with
        {
            Reasons = "DerivedRolesRequirement",
        },
        Flagged("U8", Unknown, Open, Policy(policy => policy.AddRequirements(new SelfHandlingRequirement()))) with
        {
            Reasons = "SelfHandlingRequirement",
        },
        Minimal("H1", Unknown, Roles("Admin")) with
        {
            Services = Handler<SuperAdminHandler>(),
            Actual = AdminRole,
            Witness = Open,
            Reasons = "SuperAdminHandler",
            Conservative = "The handler does not change the result of someone who already has access.",
        },
        Minimal("H2", Unknown, new AuthorizeAttribute()) with
        {
            Services = Handler<BlockingHandler>(),
            Actual = SignedIn,
            Witness = Nobody,
            Reasons = "BlockingHandler",
            Conservative = "Fail() does not change the 401 of an anonymous user.",
        },
        Minimal("H3", Open, new AllowAnonymousAttribute()) with { Services = Handler<BlockingHandler>() },
        Minimal("H4", Unknown, Roles("Admin")) with
        {
            Services = Handler<RoleHandler>(),
            Actual = AdminRole,
            Witness = Open,
            Reasons = "RoleHandler",
            Conservative = "The handler does not change the result of someone who already has access.",
        },
        Minimal("H5", SignedIn, new AuthorizeAttribute()) with { Services = Handler<RoleHandler>() },
        Minimal("H6", UnknownSignedIn, new AuthorizeAttribute(), Roles("Admin")) with
        {
            Services = Handler<RoleHandler>(),
            Actual = AdminRole,
            Witness = SignedIn,
            Reasons = "RoleHandler",
            Conservative = "The handler does not change the result of someone who already has access.",
        },

        // 5.5 MVC filters
        new("G1", SignedIn) { Controller = typeof(PlainController), Services = Filter(new AuthorizeFilter()) },
        new("G2", AdminRole)
        {
            Controller = typeof(AuthorizedController),
            Services = Filter(new AuthorizeFilter("AdminOnly")),
        },
        new("G3", BothRoles)
        {
            Controller = typeof(UserRoleController),
            Services = Filter(new AuthorizeFilter("AdminOnly")),
        },
        new("G4", Open)
        {
            Controller = typeof(AnonymousActionController),
            Services = Filter(new AuthorizeFilter("AdminOnly")),
        },
        Minimal("G5", Open) with { Services = Filter(new AuthorizeFilter()) },
        new("G6", Unknown)
        {
            Controller = typeof(PlainController),
            Services = Filter(new DenyFilter()),
            Actual = Raw403,
            Reasons = "DenyFilter",
            Conservative = "A custom filter can reject on any condition.",
        },
        new("G7", Unknown)
        {
            Controller = typeof(AnonymousActionController),
            Services = Filter(new TypeFilterAttribute(typeof(DenyFilter))),
            Actual = Raw403,
            Reasons = "DenyFilter",
            Conservative = "A custom filter does not have to respect [AllowAnonymous].",
        },
        new("G8", UserRole)
        {
            Controller = typeof(UserRoleController),
            Services = Filter(new AllowAnonymousFilter()),
        },
        new("G9", Unknown)
        {
            Controller = typeof(PlainController),
            Services = Filter(new DenyFilterFactory()),
            Actual = Raw403,
            Reasons = "DenyFilterFactory",
            Conservative = "The metadata does not show which filter a custom factory creates.",
        },
        new("G10", Open)
        {
            Controller = typeof(PlainController),
            Services = services =>
            {
                services.AddControllersWithViews();
                Filter(new AutoValidateAntiforgeryTokenAttribute())(services);
            },
        },
        new("G11", BothRoles)
        {
            Controller = typeof(PlainController),
            Services = Filter(new AuthorizeFilter("AdminOnly"), new AuthorizeFilter([Roles("User")])),
        },
        new("G12", Unknown) // The filter builds its policy before it looks at [AllowAnonymous].
        {
            Controller = typeof(AnonymousActionController),
            Services = Filter(new AuthorizeFilter("typo")),
            Actual = Broken,
            Reasons = "invalid policy: InvalidOperationException",
            Conservative = "Every request fails, so there is no authorization result.",
        },
        new("G13", UserRole)
        {
            Controller = typeof(UserRoleController),
            Services = Filter(new AuthorizeFilter("AdminOnly"), new AllowAnonymousFilter()),
        },
        new("G14", UnknownSignedIn)
        {
            Controller = typeof(PlainController),
            Services = Filter(new AuthorizeFilter(Policy(
                policy => policy.AddAuthenticationSchemes(TestAuthHandler.Alt).RequireRole("Admin")))),
            Actual = "401 401 401 401 401",
            Witness = Open,
            WitnessHeader = SignedInWithAlt,
            Reasons = "scheme Alt",
        },
        new("G15", Unknown)
        {
            Controller = typeof(PlainController),
            Map = app => app.MapControllers().ShortCircuit(),
            Services = Filter(new AuthorizeFilter()),
            Actual = "401 401 401 401 401",
            Reasons = "AuthorizeFilter",
            Conservative = "The result depends on whether UseAuthentication runs before UseRouting.",
        },
        new("G16", UnknownSignedIn)
        {
            Controller = typeof(PlainController),
            Services = services =>
            {
                Filter(new AuthorizeFilter())(services);
                Fallback(Policy(policy => policy.AddAuthenticationSchemes(TestAuthHandler.Alt).RequireAssertion(_ => true)))(services);
            },
            Evaluate = matrix => matrix.EvaluateAssertions(),
            Actual = "401 401 401 401 401",
            Reasons = "RequireAssertion, scheme Alt",
            Conservative = "Nobody said which users the other scheme sees.",
        },
        new("G17", Unknown)
        {
            Controller = typeof(PlainController),
            Services = Filter(new AuthorizeFilter(Policy(policy => policy.RequireAssertion(UserCode.HasFlag)))),
            Evaluate = matrix => matrix.EvaluateAssertions(),
            Actual = Nobody,
            Reasons = "RequireAssertion",
            Conservative = "Handlers called by a filter receive another resource, so the library does not run them.",
        },
        new("G18", Unknown)
        {
            Controller = typeof(PlainController),
            Services = Filter(new DerivedAuthorizeFilter()),
            Actual = SignedIn,
            Reasons = "DerivedAuthorizeFilter",
            Conservative = "A subclass can do anything.",
        },
        new("G19", IsNet11 ? SignedIn : AdminRole) // Before .NET 11 the filter overlooks the policy of the endpoint.
        {
            Controller = typeof(PlainController),
            Map = app => app.MapControllers().WithMetadata(SignedInPolicy),
            Services = services =>
            {
                Filter(new AuthorizeFilter())(services);
                Fallback(AdminPolicy)(services);
            },
        },
        new("G20", IsNet11 ? $"{UnknownSignedIn} OK" : $"{UnknownSignedIn} ?")
        {
            ExtraProfile = profile => profile.WithScheme(TestAuthHandler.Alt),
            Controller = typeof(PlainController),
            Map = app => app.MapControllers().WithMetadata(Policy(
                policy => policy.AddAuthenticationSchemes(TestAuthHandler.Alt).RequireAuthenticatedUser())),
            Services = Filter(new AuthorizeFilter()),
            Actual = "401 401 401 401 401 OK",
            Reasons = IsNet11 ? "scheme Alt" : "AuthorizeFilter, scheme Alt",
            Conservative = "Before .NET 11 the filter takes the user from the policy of the endpoint, which has another scheme.",
        },

        // 5.6 Authentication schemes. The profiles sign in with the default scheme, "Test".
        WithScheme("S1", "401 401 401 401 401", Open, Policy(
            policy => policy.AddAuthenticationSchemes(TestAuthHandler.Alt).RequireAuthenticatedUser())),
        WithScheme("S2", "401 401 401 401 401", Open, Policy(
            policy => policy.AddAuthenticationSchemes(TestAuthHandler.Alt).RequireRole("Admin"))),
        WithScheme("S3", "401 401 401 401 401", Open,
            new AuthorizeAttribute { AuthenticationSchemes = TestAuthHandler.Alt }),
        WithScheme("S4", AdminRole, Open, Policy(
            policy => policy.AddAuthenticationSchemes(TestAuthHandler.Main, TestAuthHandler.Alt).RequireRole("Admin"))) with
        {
            Conservative = "Admin already has access with the default scheme alone.",
        },
        Minimal("S5", AdminRole, Policy(
            policy => policy.AddAuthenticationSchemes(TestAuthHandler.Main).RequireRole("Admin"))),
        SignedInWith("S6", "401 ? ? ? ? OK", "401 401 401 401 401 OK", profile => profile.WithScheme(TestAuthHandler.Alt),
            Policy(policy => policy.AddAuthenticationSchemes(TestAuthHandler.Alt).RequireRole("Admin"))),
        SignedInWith("S7", "401 ? ? ? ? 401", "401 401 401 401 401 401", profile => profile.WithScheme(TestAuthHandler.Main),
            Policy(policy => policy.AddAuthenticationSchemes(TestAuthHandler.Alt).RequireRole("Admin"))),
        SignedInWith("S8", $"{AdminRole} 401", null, profile => profile.WithScheme(TestAuthHandler.Alt), Roles("Admin")),
        SignedInWith("S9", "401 ? ? ? ? OK", $"{AdminRole} OK", profile => profile.WithScheme(TestAuthHandler.Alt),
            Policy(policy => policy
                .AddAuthenticationSchemes(TestAuthHandler.Main, TestAuthHandler.Alt).RequireRole("Admin"))),
        SignedInWith("S10", $"{AdminRole} OK", null,
            profile => profile.WithScheme(TestAuthHandler.Main).WithScheme(TestAuthHandler.Alt), Roles("Admin")),
        SignedInWith("S11", "401 ? ? ? ? ?", "401 401 401 401 401 OK", profile => profile.WithScheme(TestAuthHandler.Alt),
            Policy(policy => policy.AddAuthenticationSchemes("Smart").RequireRole("Admin"))) with
        {
            Services = services => services.AddAuthentication()
                .AddPolicyScheme("Smart", null, options => options.ForwardDefaultSelector = _ => TestAuthHandler.Alt),
            Reasons = "scheme Smart",
        },
        SignedInWith("S12", "OK ? ? ? ? OK", "OK OK OK OK OK OK", profile => profile.WithScheme(TestAuthHandler.Main),
            Policy(policy => policy.AddAuthenticationSchemes(TestAuthHandler.Alt)
                .RequireAssertion(context => context.User.Identity?.IsAuthenticated != true))) with
        {
            Evaluate = matrix => matrix.EvaluateAssertions(),
        },

        // Requirements that the test declares as depending only on the user
        Permission<PermissionHandler>("V1", AdminRole),
        Permission<CurrentUserHandler>("V2", AdminRole),
        Permission<EndpointNameHandler>("V3", UserRole, new EndpointNameMetadata("User")),
        Permission<PermissionHandler>("V4", BothRoles, Roles("User")),
        Permission<PermissionHandler>("V5", $"{AdminRole} 403") with
        {
            ExtraProfile = profile => profile.WithRole("Admin").WithClaim("blocked", "yes"),
            Services = Handlers<PermissionHandler, BlockedUserHandler>(),
        },
        Permission<PermissionHandler>("V6", AdminRole) with
        {
            Evaluate = matrix => matrix.EvaluateRequirement<IUserRequirement>(),
        },
        Minimal("V7", Nobody, Policy(policy => policy.AddRequirements(new OrphanRequirement()))) with
        {
            Evaluate = matrix => matrix.EvaluateRequirement<OrphanRequirement>(),
        },
        Minimal("V8", $"{AdminRole} OK", Roles("Admin")) with
        {
            ExtraProfile = profile => profile.WithClaim("super", "yes"),
            Services = Handler<SuperAdminRoleHandler>(),
            Evaluate = matrix => matrix.EvaluateRequirement<RolesAuthorizationRequirement>(),
        },
        Permission<CarefulFlagHandler>("V9", Unknown) with
        {
            Actual = Nobody,
            Witness = Open,
            Reasons = "CarefulFlagHandler reads the request",
        },
        Permission<ConstructorFlagHandler>("V10", Unknown) with
        {
            Actual = Nobody,
            Witness = Open,
            Reasons = "a handler's constructor reads the request",
        },
        Permission<RouteHandler>("V11", Unknown) with
        {
            Actual = Open,
            Reasons = "RouteHandler reads the request",
            Conservative = "Route values differ between requests.",
        },
        Permission<ThrowingHandler>("V12", Unknown) with
        {
            Actual = Broken,
            Reasons = "ThrowingHandler throws TimeoutException",
            Conservative = "Every request fails, so there is no authorization result.",
        },
        Permission<PermissionHandler>("V13", "401 403 403 ? ?", new FlagAttribute()) with
        {
            Services = Handlers<PermissionHandler, FlagHandler>(),
            Actual = Nobody,
            Witness = AdminRole,
            Reasons = "FlagRequirement",
        },
        Permission<PermissionHandler>("V14", Unknown) with
        {
            Services = Handlers<PermissionHandler, SuperAdminHandler>(),
            Actual = AdminRole,
            Witness = Open,
            Reasons = "SuperAdminHandler",
            Conservative = "The handler does not change the result of someone who already has access.",
        },
        Assertion("V15", AdminRole, context => context.User.IsInRole("Admin")),
        Assertion("V16", $"{Nobody} OK", HasScope) with
        {
            ExtraProfile = profile => profile.WithScopes("orders.read", "orders.write"),
        },
        Assertion("V17", $"{Nobody} 403", HasScope) with { ExtraProfile = profile => profile.WithScopes("orders.writeall") },
        Assertion("V18", Unknown, UserCode.HasFlag) with
        {
            Actual = Nobody,
            Witness = Open,
            Reasons = "RequireAssertion reads the request",
        },

        // 5.7 Broken configuration
        Invalid("E1", "missing policy typo", new AuthorizeAttribute("typo")),
        Invalid("E2", "missing policy typo", new AllowAnonymousAttribute(), new AuthorizeAttribute("typo")),
        Invalid("E3", "invalid policy: InvalidOperationException", Roles("")),
        Invalid("E4", "invalid policy: InvalidOperationException", new EmptyRequirementAttribute()),
        Invalid("E5", "[Authorize] with ShortCircuit") with
        {
            Map = app => app.MapGet("/", UserCode.Endpoint).RequireAuthorization().ShortCircuit(),
        },
        Invalid("E6", "invalid policy: KeyNotFoundException", new AuthorizeAttribute("typo")) with
        {
            Services = services => services.AddSingleton<IAuthorizationPolicyProvider, ThrowingPolicyProvider>(),
        },
        Invalid("E7", "missing scheme Typo", new AuthorizeAttribute { AuthenticationSchemes = "Typo" }),
        Invalid("E8", "missing scheme Typo", new AllowAnonymousAttribute(),
            new AuthorizeAttribute { AuthenticationSchemes = "Test,Typo" }),
        Invalid("L7", "no default authentication scheme", new AuthorizeAttribute()) with
        {
            Services = services => services.Configure<AuthenticationOptions>(options => options.DefaultScheme = null),
        },
    ];

    /// <summary>
    /// The plan, §6: things the library cannot see. The matrix differs from the application on purpose,
    /// and the README has to describe each of them.
    /// </summary>
    public static IReadOnlyList<ConformanceCase> KnownLimitations { get; } =
    [
        new("L1", SignedIn) // The method itself returns 403, which is not an authorization result.
        {
            Map = app => app.MapGet("/", (HttpContext context) =>
            {
                UserCode.Reach(context);
                return Results.StatusCode(403);
            }).RequireAuthorization(),
        },
        Minimal("L2", Open) with
        {
            Middleware = app => app.Use((HttpContext context, RequestDelegate next) =>
            {
                if (!context.User.IsInRole("User"))
                {
                    return next(context);
                }

                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return Task.CompletedTask;
            }),
            Actual = "OK OK raw403 OK raw403",
        },
        Minimal("L3", SignedIn) with
        {
            Pipeline = Pipeline.WithoutAuthorization,
            Services = Fallback(SignedInPolicy),
            Actual = Open,
        },
        Minimal("L3a", SignedIn, new AuthorizeAttribute()) with
        {
            Pipeline = Pipeline.WithoutAuthorization,
            Actual = Broken,
        },
        Minimal("L4", Open, new AllowAnonymousAttribute()) with
        {
            Pipeline = Pipeline.AuthorizationBeforeRouting,
            Services = Fallback(AdminPolicy),
            Actual = AdminRole,
        },
        Minimal("L5", SignedIn, new AuthorizeAttribute()) with
        {
            Services = services => services.AddSingleton<IAuthorizationMiddlewareResultHandler, HidingResultHandler>(),
            Actual = "raw404 OK OK OK OK",
        },
        Minimal("L6", AdminRole, Roles("Admin")) with
        {
            Services = services => services.AddTransient<IClaimsTransformation, PromotingTransformation>(),
            Actual = SignedIn,
        },
        new("L8", Open)
        {
            Map = app => app.MapGet("/", UserCode.Endpoint)
                .AddEndpointFilter((_, _) => ValueTask.FromResult<object?>(Results.StatusCode(403))),
            Actual = Raw403,
        },
    ];

    private static ConformanceCase Minimal(string id, string matrix, params object[] metadata) => new(id, matrix)
    {
        Map = app => app.MapGet("/", UserCode.Endpoint).WithMetadata(metadata),
    };

    /// <summary>The same profile is rejected without the flag and allowed with it.</summary>
    private static ConformanceCase Flagged(string id, string matrix, string withFlag, params object[] metadata) =>
        Minimal(id, matrix, metadata) with
        {
            Services = Handler<FlagHandler>(),
            Actual = Nobody,
            Witness = withFlag,
            Reasons = "FlagRequirement",
        };

    private static ConformanceCase WithScheme(string id, string actual, string withAlt, params object[] metadata) =>
        Minimal(id, UnknownSignedIn, metadata) with
        {
            Actual = actual,
            Witness = withAlt,
            WitnessHeader = SignedInWithAlt,
            Reasons = "scheme Alt",
        };

    /// <summary>The extra profile is an administrator who signs in with the given schemes.</summary>
    private static ConformanceCase SignedInWith(
        string id, string matrix, string? actual, Action<AccessProfileBuilder> signIn, params object[] metadata) =>
        Minimal(id, matrix, metadata) with
        {
            Actual = actual,
            ExtraProfile = profile => signIn(profile.WithRole("Admin")),
            Reasons = matrix.Contains('?') ? "scheme Alt" : "",
            Conservative = "Nobody said which users the other scheme sees.",
        };

    private static ConformanceCase Permission<THandler>(string id, string matrix, params object[] metadata)
        where THandler : class, IAuthorizationHandler =>
        Minimal(id, matrix, [Policy(policy => policy.AddRequirements(new PermissionRequirement("Admin"))), .. metadata]) with
        {
            Services = services =>
            {
                services.AddHttpContextAccessor().AddScoped<CurrentUser>();
                services.AddScoped<IAuthorizationHandler, THandler>();
            },
            Evaluate = matrix => matrix.EvaluateRequirement<PermissionRequirement>(),
        };

    private static ConformanceCase Assertion(string id, string matrix, Func<AuthorizationHandlerContext, bool> assertion) =>
        Minimal(id, matrix, Policy(policy => policy.RequireAssertion(assertion))) with
        {
            Evaluate = matrix => matrix.EvaluateAssertions(),
        };

    private static bool HasScope(AuthorizationHandlerContext context) =>
        context.User.FindFirst("scope")?.Value.Split(' ').Contains("orders.write") == true;

    /// <summary>Authorization that a short-circuited endpoint silently ignores. Newer versions refuse it.</summary>
    private static ConformanceCase IgnoredBeforeNet11(string id, object metadata) =>
        (IsNet11 ? Invalid(id, "[Authorize] with ShortCircuit") : new ConformanceCase(id, Open)) with
        {
            Map = app => app.MapGet("/", UserCode.Endpoint).WithMetadata(metadata).ShortCircuit(),
        };

    private static ConformanceCase Invalid(string id, string reason, params object[] metadata) =>
        Minimal(id, Unknown, metadata) with
        {
            Actual = Broken,
            Reasons = reason,
            Conservative = "Every request fails, so there is no authorization result.",
        };

    private static AuthorizeAttribute Roles(string roles) => new() { Roles = roles };

    private static AuthorizationPolicy Policy(Action<AuthorizationPolicyBuilder> configure)
    {
        var builder = new AuthorizationPolicyBuilder();
        configure(builder);
        return builder.Build();
    }

    private static Action<IServiceCollection> Default(AuthorizationPolicy policy) =>
        services => services.Configure<AuthorizationOptions>(options => options.DefaultPolicy = policy);

    private static Action<IServiceCollection> Fallback(AuthorizationPolicy policy) =>
        services => services.Configure<AuthorizationOptions>(options => options.FallbackPolicy = policy);

    private static Action<IServiceCollection> Handler<THandler>() where THandler : class, IAuthorizationHandler =>
        services => services.AddSingleton<IAuthorizationHandler, THandler>();

    private static Action<IServiceCollection> Handlers<TFirst, TSecond>()
        where TFirst : class, IAuthorizationHandler
        where TSecond : class, IAuthorizationHandler =>
        services => services.AddSingleton<IAuthorizationHandler, TFirst>().AddSingleton<IAuthorizationHandler, TSecond>();

    private static Action<IServiceCollection> Filter(params IFilterMetadata[] filters) =>
        services => services.Configure<MvcOptions>(options =>
        {
            foreach (var filter in filters)
            {
                options.Filters.Add(filter);
            }
        });
}
