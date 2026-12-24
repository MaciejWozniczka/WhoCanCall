using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Authorization;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace WhoCanCall.Conformance;

/// <summary>Counts calls to application code. Building a matrix must not cause any.</summary>
public sealed class ExecutionCounter
{
    private int _count;

    public int Count => _count;

    public void Increment() => Interlocked.Increment(ref _count);
}

/// <summary>Code that an application could contain. Custom logic depends on a request header.</summary>
internal static class UserCode
{
    public const string ReachedHeader = "X-Reached";

    public static IResult Endpoint(HttpContext context)
    {
        Reach(context);
        return Results.Ok();
    }

    public static void Reach(HttpContext context)
    {
        Count(context);
        context.Response.Headers[ReachedHeader] = "1";
    }

    public static bool HasFlag(AuthorizationHandlerContext context) =>
        context.Resource is HttpContext http && HasFlag(http);

    public static bool HasFlag(HttpContext context)
    {
        Count(context);
        return context.Request.Headers.ContainsKey(TestAuthHandler.FlagHeader);
    }

    private static void Count(HttpContext context) =>
        context.RequestServices.GetRequiredService<ExecutionCounter>().Increment();
}

internal sealed class FlagRequirement : IAuthorizationRequirement;

internal sealed class OrphanRequirement : IAuthorizationRequirement;

internal sealed class FlagHandler : AuthorizationHandler<FlagRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, FlagRequirement requirement)
    {
        if (UserCode.HasFlag(context))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

internal sealed class DerivedRolesRequirement() : RolesAuthorizationRequirement(["Admin"])
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, RolesAuthorizationRequirement requirement)
    {
        if (UserCode.HasFlag(context))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

internal sealed class SelfHandlingRequirement : AuthorizationHandler<SelfHandlingRequirement>, IAuthorizationRequirement
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, SelfHandlingRequirement requirement)
    {
        if (UserCode.HasFlag(context))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

internal sealed class SuperAdminHandler : IAuthorizationHandler
{
    public Task HandleAsync(AuthorizationHandlerContext context)
    {
        if (UserCode.HasFlag(context))
        {
            foreach (var requirement in context.PendingRequirements.ToList())
            {
                context.Succeed(requirement);
            }
        }

        return Task.CompletedTask;
    }
}

internal sealed class BlockingHandler : IAuthorizationHandler
{
    public Task HandleAsync(AuthorizationHandlerContext context)
    {
        if (UserCode.HasFlag(context))
        {
            context.Fail();
        }

        return Task.CompletedTask;
    }
}

internal sealed class RoleHandler : AuthorizationHandler<RolesAuthorizationRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, RolesAuthorizationRequirement requirement)
    {
        if (UserCode.HasFlag(context))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

[AttributeUsage(AttributeTargets.All)]
internal sealed class FlagAttribute : Attribute, IAuthorizationRequirementData
{
    public IEnumerable<IAuthorizationRequirement> GetRequirements() => [new FlagRequirement()];
}

[AttributeUsage(AttributeTargets.All)]
internal sealed class AdminRequirementAttribute : Attribute, IAuthorizationRequirementData
{
    public IEnumerable<IAuthorizationRequirement> GetRequirements() => [new RolesAuthorizationRequirement(["Admin"])];
}

[AttributeUsage(AttributeTargets.All)]
internal sealed class EmptyRequirementAttribute : Attribute, IAuthorizationRequirementData
{
    public IEnumerable<IAuthorizationRequirement> GetRequirements() => [];
}

internal sealed class AuthorizeWithFlagAttribute : AuthorizeAttribute, IAuthorizationRequirementData
{
    public IEnumerable<IAuthorizationRequirement> GetRequirements() => [new FlagRequirement()];
}

internal sealed class DenyFilter : IAuthorizationFilter
{
    public void OnAuthorization(AuthorizationFilterContext context) => context.Result = new StatusCodeResult(403);
}

/// <summary>Creates a filter that is not visible in the metadata.</summary>
internal sealed class DenyFilterFactory : IFilterFactory
{
    public bool IsReusable => false;

    public IFilterMetadata CreateInstance(IServiceProvider serviceProvider) => new DenyFilter();
}

/// <summary>Returns a policy for names that nobody registered.</summary>
internal sealed class DynamicPolicyProvider(IOptions<AuthorizationOptions> options)
    : DefaultAuthorizationPolicyProvider(options)
{
    public override async Task<AuthorizationPolicy?> GetPolicyAsync(string policyName) =>
        await base.GetPolicyAsync(policyName) ?? new AuthorizationPolicyBuilder().RequireRole("User").Build();
}

internal sealed class ThrowingPolicyProvider(IOptions<AuthorizationOptions> options)
    : DefaultAuthorizationPolicyProvider(options)
{
    public override Task<AuthorizationPolicy?> GetPolicyAsync(string policyName) =>
        throw new KeyNotFoundException(policyName);
}

internal sealed class HidingResultHandler : IAuthorizationMiddlewareResultHandler
{
    public Task HandleAsync(
        RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Succeeded)
        {
            return next(context);
        }

        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return Task.CompletedTask;
    }
}

internal sealed class PromotingTransformation : IClaimsTransformation
{
    public Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        principal.AddIdentity(new ClaimsIdentity([new Claim(ClaimTypes.Role, "Admin")]));
        return Task.FromResult(principal);
    }
}

/// <summary>A marker that an application can put on all its requirements that depend only on the user.</summary>
internal interface IUserRequirement : IAuthorizationRequirement;

/// <summary>Met by the handlers below, each of which finds the user in another way.</summary>
internal sealed class PermissionRequirement(string role) : IUserRequirement
{
    public string Role { get; } = role;
}

internal sealed class PermissionHandler : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        if (context.User.IsInRole(requirement.Role))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

/// <summary>A scoped service that remembers the user for the rest of the request.</summary>
internal sealed class CurrentUser(IHttpContextAccessor accessor)
{
    public ClaimsPrincipal? Value
    {
        get
        {
            var context = accessor.HttpContext;
            if (context is null)
            {
                return null;
            }

            if (!context.Items.ContainsKey(typeof(CurrentUser)))
            {
                context.Items[typeof(CurrentUser)] = context.User;
            }

            return (ClaimsPrincipal?)context.Items[typeof(CurrentUser)];
        }
    }
}

internal sealed class CurrentUserHandler(CurrentUser user) : AuthorizationHandler<PermissionRequirement>
{
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        await Task.Yield();
        if (user.Value?.IsInRole(requirement.Role) == true)
        {
            context.Succeed(requirement);
        }
    }
}

internal sealed class EndpointNameHandler : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        var role = (context.Resource as HttpContext)?.GetEndpoint()?.Metadata.GetMetadata<IEndpointNameMetadata>()?.EndpointName;
        if (role is not null && context.User.IsInRole(role))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

/// <summary>Hides that it reads the request.</summary>
internal sealed class CarefulFlagHandler(IHttpContextAccessor accessor) : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        try
        {
            if (accessor.HttpContext?.Request.Headers.ContainsKey(TestAuthHandler.FlagHeader) == true)
            {
                context.Succeed(requirement);
            }
        }
        catch (Exception)
        {
            // An application can swallow anything.
        }

        return Task.CompletedTask;
    }
}

internal sealed class ConstructorFlagHandler(IHttpContextAccessor accessor) : AuthorizationHandler<PermissionRequirement>
{
    private readonly bool _hasFlag = accessor.HttpContext?.Request.Headers.ContainsKey(TestAuthHandler.FlagHeader) == true;

    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        if (_hasFlag)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

internal sealed class RouteHandler : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        if (context.Resource is HttpContext http && http.GetRouteValue("missing") is null)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

internal sealed class ThrowingHandler : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement) =>
        throw new TimeoutException();
}

internal sealed class BlockedUserHandler : AuthorizationHandler<PermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        if (context.User.HasClaim("blocked", "yes"))
        {
            context.Fail();
        }

        return Task.CompletedTask;
    }
}

/// <summary>Lets one more kind of user pass every role check.</summary>
internal sealed class SuperAdminRoleHandler : AuthorizationHandler<RolesAuthorizationRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, RolesAuthorizationRequirement requirement)
    {
        if (context.User.HasClaim("super", "yes"))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

internal sealed class DerivedAuthorizeFilter : AuthorizeFilter
{
    public override Task OnAuthorizationAsync(AuthorizationFilterContext context) => Task.CompletedTask;
}
