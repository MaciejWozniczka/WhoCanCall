using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace SampleApi.Controllers;

[ApiController]
[Authorize]
[Route("orders")]
public sealed class OrdersController : ControllerBase
{
    [HttpGet]
    public IActionResult GetAll() => Ok(Array.Empty<string>());

    [HttpGet("{id:int}")]
    [Authorize(Roles = "User,Admin")]
    public IActionResult Get(int id) => Ok(id);

    [HttpPost]
    [Authorize(Roles = "User")]
    [Authorize(Roles = "Admin")]
    public IActionResult Create() => NoContent();

    [HttpDelete("{id:int}")]
    [Authorize(Roles = "Admin")]
    public IActionResult Delete(int id) => NoContent();

    [HttpGet("public")]
    [AllowAnonymous]
    public IActionResult GetPublic() => Ok();
}
