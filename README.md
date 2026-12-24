# WhoCanCall

[![CI](https://github.com/MaciejWozniczka/WhoCanCall/actions/workflows/ci.yml/badge.svg)](https://github.com/MaciejWozniczka/WhoCanCall/actions/workflows/ci.yml)

**Who can call which endpoint?** WhoCanCall answers this question in a test of your ASP.NET Core application. It reads the endpoints of the running application, calculates access for the roles and claims you list, and compares the result with a file approved in your repository. When access changes, the test fails and the change is visible in the pull request.

```text
Endpoint              Anonymous  User  Admin  Support
GET    /health        OK         OK    OK     OK       (no decision)
GET    /orders        401        OK    OK     OK
GET    /reports/{id}  401        ?     ?      ?        (unknown: RequireAssertion)
GET    /tickets       401        403   403    OK
DELETE /users/{id}    401        403   OK     403
```

- Works with controllers and minimal APIs on .NET 8 and later.
- Works with every test framework. The package has no dependencies besides ASP.NET Core.
- Never runs your endpoints, sends no requests and collects no telemetry.
- Shows `?` with a reason when a result depends on something it cannot evaluate. It does not guess.

Read [what it cannot see](https://github.com/MaciejWozniczka/WhoCanCall#what-it-cannot-see) before you rely on it.

## Quick start

Add the package to a test project that uses `Microsoft.AspNetCore.Mvc.Testing`:

```bash
dotnet add package WhoCanCall
```

Then write two tests:

```csharp
public class AuthorizationTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public Task Access_has_not_changed() =>
        AccessMatrix.For(factory.Services)
            .Anonymous()
            .Authenticated()
            .Role("Admin")
            .VerifyAsync();

    [Fact]
    public Task Every_endpoint_has_access_decision() =>
        AccessMatrix.For(factory.Services)
            .Exclude("/health")
            .AssertEveryEndpointIsDecidedAsync();
}
```

The first test fails once, because nobody has approved the matrix yet. Check `AuthorizationTests.Access_has_not_changed.received.txt` next to the test, rename it to `.approved.txt` and commit it. You can also run the test with the environment variable `WHOCANCALL_UPDATE=1`. Add `*.received.txt` to `.gitignore`.

From now on, a removed `[Authorize]` looks like this:

```text
Access changed for 1 endpoint:

DELETE /users/{id}
  Anonymous:     401 -> OK
  Authenticated: 403 -> OK
  Decision:      yes -> no decision
```

Use both tests. The first one shows every change. The second one finds endpoints that nobody thought about.

## Results

| Result | Meaning |
|---|---|
| `OK` | Authorization lets the request through. It does not mean HTTP 200 |
| `401` | An anonymous user is rejected (challenge) |
| `403` | A signed-in user has no permission (forbid) |
| `?` | The result depends on something the library cannot evaluate, or the configuration is broken |

`401` and `403` are logical results. The application can answer differently, e.g. cookie authentication usually redirects to a login page.

`(no decision)` means that the endpoint has no authorization metadata, no `[AllowAnonymous]`, no `AuthorizeFilter`, and the application has no `FallbackPolicy`.

### When the result is `?`

| Reason | Which results |
|---|---|
| `RequireAssertion` or your own requirement | Where every known requirement is met. A certain `401` or `403` stays |
| `AuthorizeFilter` or your own MVC authorization filter, also a global one | The same |
| A scheme other than the default one | Signed-in profiles |
| Your own `IAuthorizationHandler` for a built-in requirement | Results that depend on that requirement |
| Your own `IAuthorizationHandler` for every requirement, or a replaced authorization service | Every endpoint with a policy |
| Broken configuration, e.g. a typo in the name of a policy or a scheme | All |

Known requirements are: signed-in user, role, claim and user name.

## Profiles

| Method | Column |
|---|---|
| `.Anonymous()` | A user who is not signed in |
| `.Authenticated()` | A signed-in user without roles. Recommended in every test |
| `.Role("Admin")` | A user with one role |
| `.Roles("User", "Admin")` | One user with both roles |
| `.Profile("Support", p => p.WithRole("User").WithClaim("department", "support").WithUserName("alice"))` | Any combination |

A profile describes the user **after** `IClaimsTransformation`. If your application adds roles there, add them to the profile.

## Options

- `.Exclude("/health")` leaves out a route template, `.Exclude(endpoint => ...)` leaves out whatever matches.
- `.Label(endpoint => ...)` gives a row its own name. You need it when two endpoints differ only in something that the matrix does not show, e.g. an API version in a header.
- `.AssertEveryEndpointIsDecidedAsync(strict: true)` requires a decision on the endpoint, its controller or its group. `FallbackPolicy` and a global filter are not enough.
- `.VerifyAsync(directory: ...)` sets the directory of the files. You need it when the build replaces source paths, e.g. with `ContinuousIntegrationBuild`.
- `.RunsInCI()` says that this is a build server, where the approved file is never overwritten. GitHub Actions, GitLab, Azure Pipelines, TeamCity and Jenkins are detected without it.
- `.BuildAsync()` returns the matrix as an object, e.g. for your own report.

## Static files

Files from `MapStaticAssets()` with the same results are one row, `[static files]`. A file with other results has its own row. Nothing is hidden, so these files also need a decision: use `app.MapStaticAssets().AllowAnonymous()` or `.Exclude(...)`.

In tests, ASP.NET Core also adds the endpoint `/{**path:file}` for files created after the start. Set `DisableStaticAssetNotFoundRuntimeFallback` to `true` in the configuration to remove it.

Files from `UseStaticFiles()` are not endpoints, so they are not in the matrix.

## What it cannot see

`OK` means only that the endpoint's authorization lets the user in. The library does not see:

- **Whether `UseAuthorization()` is in the right place.** Without it, or with a wrong order of middleware, the matrix can show protection that does not exist.
- **Checks inside your methods**, e.g. whether an order belongs to the user (IDOR).
- **Your own middleware, minimal API endpoint filters** (`AddEndpointFilter`) **and MVC filters that are not authorization filters.** They can reject a request that the matrix shows as `OK`.
- **`IClaimsTransformation`.** The matrix shows `403` if the profile does not have the roles that it adds.
- **Your own `IAuthorizationMiddlewareResultHandler`.** It can change the outcome.
- **Changes inside an assertion, a handler or a filter.** The result is `?` before and after.

The library assumes that an `AuthorizationHandler<T>` for your own requirement decides only about that requirement.

Building the matrix creates your authorization handlers, so their constructors run. Their logic does not.

## How it is tested

[`tests/WhoCanCall.Conformance`](https://github.com/MaciejWozniczka/WhoCanCall/tree/main/tests/WhoCanCall.Conformance) starts a real application for each of more than 70 configurations, sends requests as every profile and compares the answers with the matrix. Every result other than `?` must be true. The limitations above are tested too.

```bash
dotnet test
dotnet run -c Release -f net10.0 --project benchmarks/WhoCanCall.Benchmarks
```

You need the .NET 10 SDK and the ASP.NET Core 8 runtime.

## License

[MIT](https://github.com/MaciejWozniczka/WhoCanCall/blob/main/LICENSE)
