using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace WhoCanCall.Conformance;

/// <summary>Each controller has one action, so a case sees only its own endpoint.</summary>
[Route("controller")]
public abstract class SingleActionController : ControllerBase
{
    protected IActionResult Reach()
    {
        UserCode.Reach(HttpContext);
        return Ok();
    }
}

public sealed class PlainController : SingleActionController
{
    [HttpGet]
    public IActionResult Get() => Reach();
}

public sealed class AuthorizedController : SingleActionController
{
    [HttpGet, Authorize]
    public IActionResult Get() => Reach();
}

public sealed class UserRoleController : SingleActionController
{
    [HttpGet, Authorize(Roles = "User")]
    public IActionResult Get() => Reach();
}

public sealed class AnonymousActionController : SingleActionController
{
    [HttpGet, AllowAnonymous]
    public IActionResult Get() => Reach();
}

#pragma warning disable ASP0026 // The analyzer warns about exactly the mistake that this case checks.
[AllowAnonymous]
public sealed class AnonymousWithAdminActionController : SingleActionController
{
    [HttpGet, Authorize(Roles = "Admin")]
    public IActionResult Get() => Reach();
}
#pragma warning restore ASP0026

[Authorize(Roles = "User")]
public sealed class UserWithAdminActionController : SingleActionController
{
    [HttpGet, Authorize(Roles = "Admin")]
    public IActionResult Get() => Reach();
}
