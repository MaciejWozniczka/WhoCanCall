namespace WhoCanCall;

/// <summary>One endpoint with one HTTP method.</summary>
public sealed record AccessRow
{
    /// <summary>The HTTP method, or <c>ANY</c> when the endpoint accepts all of them.</summary>
    public required string Method { get; init; }

    /// <summary>
    /// The route template with the host restriction, if there is one, or the text from
    /// <see cref="AccessMatrixBuilder.Label"/>. Together with <see cref="Method"/> it is unique in the matrix.
    /// </summary>
    public required string Label { get; init; }

    /// <summary>The results, in the order of <see cref="AccessMatrixResult.Profiles"/>.</summary>
    public required IReadOnlyList<Access> Results { get; init; }

    /// <summary>The sorted names of whatever made some results <see cref="Access.Unknown"/>.</summary>
    public IReadOnlyList<string> UnknownReasons { get; init; } = [];

    /// <summary>Whether somebody decided who can call the endpoint.</summary>
    public AccessDecision Decision { get; init; }

    /// <summary>Whether the endpoint is a file from <c>MapStaticAssets()</c>.</summary>
    public bool IsStaticAsset { get; init; }
}
