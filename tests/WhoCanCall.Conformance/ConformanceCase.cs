using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall.Conformance;

public enum Pipeline
{
    Standard,
    WithoutAuthorization,
    AuthorizationBeforeRouting,
}

/// <summary>
/// One endpoint in its own application. Result lists follow the profile order in <see cref="ConformanceApp.Profiles"/>.
/// </summary>
/// <param name="Id">The identifier from the conformance test plan.</param>
/// <param name="Matrix">What the library must show: <c>OK</c>, <c>401</c>, <c>403</c> or <c>?</c>.</param>
public sealed record ConformanceCase(string Id, string Matrix)
{
    /// <summary>The real outcomes. Defaults to <see cref="Matrix"/>, which is enough when nothing is unknown.</summary>
    public string? Actual { get; init; }

    /// <summary>The outcomes of the same requests with <see cref="WitnessHeader"/>: proof that "?" is justified.</summary>
    public string? Witness { get; init; }

    public (string Name, string Value) WitnessHeader { get; init; } = (TestAuthHandler.FlagHeader, "1");

    /// <summary>Why a "?" without a witness is still right.</summary>
    public string? Conservative { get; init; }

    /// <summary>The expected note in the row, without <c>unknown:</c>.</summary>
    public string Reasons { get; init; } = "";

    /// <summary>An additional profile, added as the last column.</summary>
    public Action<AccessProfileBuilder>? ExtraProfile { get; init; }

    /// <summary>Options of the matrix that let it run application code.</summary>
    public Action<AccessMatrixBuilder>? Evaluate { get; init; }

    public Action<IEndpointRouteBuilder>? Map { get; init; }

    /// <summary>A controller with exactly one action, used instead of <see cref="Map"/>.</summary>
    public Type? Controller { get; init; }

    public Action<IServiceCollection>? Services { get; init; }

    public Action<IApplicationBuilder>? Middleware { get; init; }

    public Pipeline Pipeline { get; init; }

    public override string ToString() => Id;
}
