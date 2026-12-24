using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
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
