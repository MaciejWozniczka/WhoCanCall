using Microsoft.AspNetCore.Authorization;

namespace SampleApi;

/// <summary>A custom requirement: the result depends on time, so the matrix must show "?".</summary>
public sealed class BusinessHoursRequirement : IAuthorizationRequirement;

public sealed class BusinessHoursHandler : AuthorizationHandler<BusinessHoursRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, BusinessHoursRequirement requirement)
    {
        if (DateTime.UtcNow.Hour is >= 8 and < 16)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
