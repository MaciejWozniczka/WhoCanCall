using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall.Tests;

/// <summary>Starts small applications with one default authentication scheme.</summary>
internal static class MatrixTestApp
{
    public static async Task<WebApplication> StartAsync(
        Action<WebApplication> map, Action<IServiceCollection>? configure = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication("Main").AddCookie("Main");
        builder.Services.AddAuthorization();
        configure?.Invoke(builder.Services);

        var app = builder.Build();
        map(app);
        await app.StartAsync();
        return app;
    }
}

/// <summary>Limits MVC to one controller, so that a test sees only its own endpoint.</summary>
internal static class MvcBuilderExtensions
{
    public static IMvcBuilder UseOnly<TController>(this IMvcBuilder builder) =>
        builder.ConfigureApplicationPartManager(manager =>
        {
            manager.ApplicationParts.Clear();
            manager.ApplicationParts.Add(new SingleControllerPart(typeof(TController)));
        });

    private sealed class SingleControllerPart(Type controller) : ApplicationPart, IApplicationPartTypeProvider
    {
        public override string Name => controller.Name;

        public IEnumerable<TypeInfo> Types => [controller.GetTypeInfo()];
    }
}
