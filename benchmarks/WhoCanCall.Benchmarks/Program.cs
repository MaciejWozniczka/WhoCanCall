// Goal: 500 endpoints and 5 profiles in less than 1 second, without the start of the application.
using System.Diagnostics;
using WhoCanCall;

const int EndpointCount = 500;
const int RunCount = 20;

var builder = WebApplication.CreateBuilder();
builder.Logging.ClearProviders();
builder.WebHost.UseUrls("http://127.0.0.1:0");
builder.Services.AddAuthentication("Cookies").AddCookie();
builder.Services.AddAuthorizationBuilder()
    .AddPolicy("Hr", policy => policy.RequireRole("User").RequireClaim("department", "hr"))
    .AddPolicy("Assertion", policy => policy.RequireAssertion(_ => true));

await using var app = builder.Build();
for (var i = 0; i < EndpointCount; i++)
{
    var endpoint = app.MapGet($"/items{i}/{{id}}", (int id) => id);
    _ = (i % 5) switch
    {
        0 => endpoint.AllowAnonymous(),
        1 => endpoint.RequireAuthorization(),
        2 => endpoint.RequireAuthorization("Hr"),
        3 => endpoint.RequireAuthorization("Assertion"),
        _ => endpoint,
    };
}

await app.StartAsync();

var times = new List<double>();
for (var run = 0; run < RunCount; run++)
{
    var stopwatch = Stopwatch.StartNew();
    var matrix = await AccessMatrix.For(app.Services)
        .Anonymous()
        .Authenticated()
        .Role("User")
        .Role("Admin")
        .Roles("User", "Admin")
        .BuildAsync();
    _ = matrix.ToText();
    times.Add(stopwatch.Elapsed.TotalMilliseconds);
}

Console.WriteLine($".NET {Environment.Version}: {EndpointCount} endpoints, 5 profiles");
Console.WriteLine($"First run: {times[0]:F1} ms, median of the others: {times.Skip(1).Order().ElementAt(RunCount / 2):F1} ms");
