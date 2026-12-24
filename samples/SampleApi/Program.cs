using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using SampleApi;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
builder.Services.AddSingleton<IAuthorizationHandler, BusinessHoursHandler>();
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("CanManageUsers", policy => policy.RequireRole("Admin"))
    .AddPolicy("BusinessHours", policy => policy.RequireRole("User", "Admin").AddRequirements(new BusinessHoursRequirement()));

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

#if NET9_0_OR_GREATER
app.MapStaticAssets();
#else
app.UseStaticFiles();
#endif

app.MapControllers();

app.MapGet("/health", () => "healthy").AllowAnonymous();
app.MapGet("/version", () => "1.0");

var users = app.MapGroup("/users").RequireAuthorization();
users.MapGet("/", () => Array.Empty<string>());
users.MapDelete("/{id:int}", (int id) => Results.NoContent()).RequireAuthorization("CanManageUsers");

app.MapPost("/payments", () => Results.Accepted()).RequireAuthorization("BusinessHours");

app.Run();

/// <summary>Makes the entry point visible to WebApplicationFactory.</summary>
public partial class Program;
