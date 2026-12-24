using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace WhoCanCall.Conformance;

/// <summary>A real application with one endpoint, its matrix row and a client that signs in as a profile.</summary>
public sealed class ConformanceApp : IAsyncDisposable
{
    private const string FailedHeader = "X-Failed";

    private readonly IHost _host;
    private readonly HttpClient _client;

    private ConformanceApp(IHost host, AccessMatrixResult matrix)
    {
        _host = host;
        _client = host.GetTestClient();
        Profiles = matrix.Profiles;
        Row = Assert.Single(matrix.Rows);
        ExecutedUserCode = host.Services.GetRequiredService<ExecutionCounter>().Count;
    }

    /// <summary>Anonymous, Authenticated, User, Admin, User+Admin and the extra profile, if the case has one.</summary>
    public IReadOnlyList<AccessProfile> Profiles { get; }

    public AccessRow Row { get; }

    /// <summary>Calls to endpoints, assertions, handlers and filters while the matrix was built.</summary>
    public int ExecutedUserCode { get; }

    public static async Task<ConformanceApp> StartAsync(ConformanceCase testCase)
    {
        var host = new HostBuilder().ConfigureWebHost(web => web
            .UseTestServer()
            .ConfigureServices(services => ConfigureServices(services, testCase))
            .Configure(app => Configure(app, testCase))).Build();
        await host.StartAsync();

        var builder = AccessMatrix.For(host.Services)
            .Anonymous().Authenticated().Role("User").Role("Admin").Roles("User", "Admin");
        if (testCase.ExtraProfile is not null)
        {
            builder.Profile("Extra", testCase.ExtraProfile);
        }

        testCase.Evaluate?.Invoke(builder);
        return new ConformanceApp(host, await builder.BuildAsync());
    }

    /// <summary>
    /// The real outcome. A status code alone proves nothing, because an endpoint can return 403 too,
    /// so the endpoint and the authentication handler mark their responses.
    /// </summary>
    public async Task<string> SendAsync(AccessProfile profile, (string Name, string Value)? header = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Row.Label);
        if (profile.IsAuthenticated)
        {
            foreach (var scheme in profile.Schemes.DefaultIfEmpty(TestAuthHandler.Main))
            {
                request.Headers.Add(TestAuthHandler.HeaderFor(scheme), TestAuthHandler.Serialize(profile.Claims));
            }
        }

        if (header is var (name, value))
        {
            request.Headers.Add(name, value);
        }

        using var response = await _client.SendAsync(request);
        if (response.Headers.Contains(UserCode.ReachedHeader))
        {
            return "OK";
        }

        if (response.Headers.TryGetValues(TestAuthHandler.RejectedHeader, out var rejected))
        {
            return rejected.Single();
        }

        return response.Headers.Contains(FailedHeader) ? "500" : $"raw{(int)response.StatusCode}";
    }

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        await _host.StopAsync();
        _host.Dispose();
    }

    private static void ConfigureServices(IServiceCollection services, ConformanceCase testCase)
    {
        services.AddSingleton<ExecutionCounter>();
        services.AddRouting();
        services.AddControllers().ConfigureApplicationPartManager(manager =>
        {
            manager.ApplicationParts.Clear();
            if (testCase.Controller is not null)
            {
                manager.ApplicationParts.Add(new SingleControllerPart(testCase.Controller));
            }
        });
        services.AddAuthentication(TestAuthHandler.Main)
            .AddScheme<AuthenticationSchemeOptions, TestAuthHandler>(TestAuthHandler.Main, null)
            .AddScheme<AuthenticationSchemeOptions, TestAuthHandler>(TestAuthHandler.Alt, null);
        services.AddAuthorizationBuilder().AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
        testCase.Services?.Invoke(services);
    }

    private static void Configure(IApplicationBuilder app, ConformanceCase testCase)
    {
        // TestServer rethrows exceptions; a real server answers 500.
        app.Use(async (HttpContext context, RequestDelegate next) =>
        {
            try
            {
                await next(context);
            }
            catch (Exception)
            {
                context.Response.StatusCode = StatusCodes.Status500InternalServerError;
                context.Response.Headers[FailedHeader] = "1";
            }
        });

        if (testCase.Pipeline == Pipeline.AuthorizationBeforeRouting)
        {
            app.UseAuthentication();
            app.UseAuthorization();
            app.UseRouting();
        }
        else
        {
            app.UseRouting();
            app.UseAuthentication();
            testCase.Middleware?.Invoke(app);
            if (testCase.Pipeline == Pipeline.Standard)
            {
                app.UseAuthorization();
            }
        }

        app.UseEndpoints(endpoints =>
        {
            testCase.Map?.Invoke(endpoints);
            endpoints.MapControllers();
        });
    }

    private sealed class SingleControllerPart(Type controller) : ApplicationPart, IApplicationPartTypeProvider
    {
        public override string Name => controller.Name;

        public IEnumerable<System.Reflection.TypeInfo> Types =>
            [System.Reflection.IntrospectionExtensions.GetTypeInfo(controller)];
    }
}
