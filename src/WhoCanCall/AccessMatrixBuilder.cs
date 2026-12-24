using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace WhoCanCall;

/// <summary>Collects profiles and options, then builds or verifies the matrix.</summary>
public sealed class AccessMatrixBuilder
{
    private readonly IServiceProvider _services;
    private readonly List<AccessProfile> _profiles = [];
    private readonly List<Func<RouteEndpoint, bool>> _exclusions = [];
    private readonly HashSet<Type> _userRequirementTypes = [];
    private Func<RouteEndpoint, string?> _getCustomLabel = _ => null;
    private bool? _isCI;

    internal AccessMatrixBuilder(IServiceProvider services) => _services = services;

    /// <summary>Adds a caller who is not signed in.</summary>
    public AccessMatrixBuilder Anonymous() => Add(AccessProfile.Anonymous());

    /// <summary>Adds a signed-in caller without any role.</summary>
    public AccessMatrixBuilder Authenticated() => Add(AccessProfile.Authenticated());

    /// <summary>Adds a signed-in caller with one role.</summary>
    /// <param name="role">The role name.</param>
    public AccessMatrixBuilder Role(string role) => Add(AccessProfile.WithRoles([role]));

    /// <summary>Adds one signed-in caller who has all the given roles.</summary>
    /// <param name="roles">The role names.</param>
    public AccessMatrixBuilder Roles(params string[] roles) => Add(AccessProfile.WithRoles(roles));

    /// <summary>Adds a signed-in caller described by roles, claims and a user name.</summary>
    /// <param name="name">The column name.</param>
    /// <param name="configure">Describes the caller.</param>
    public AccessMatrixBuilder Profile(string name, Action<AccessProfileBuilder> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);

        var profile = new AccessProfileBuilder();
        configure(profile);
        return Add(profile.Build(name));
    }

    /// <summary>
    /// Runs your handlers of this requirement to get a result instead of <c>?</c>. Use it when the decision depends
    /// only on the user. The result is still <c>?</c> when a handler reads the request or throws.
    /// </summary>
    /// <typeparam name="TRequirement">The requirement, its base class or an interface.</typeparam>
    public AccessMatrixBuilder EvaluateRequirement<TRequirement>() where TRequirement : IAuthorizationRequirement
    {
        _userRequirementTypes.Add(typeof(TRequirement));
        return this;
    }

    /// <summary>
    /// Runs your <c>RequireAssertion</c> functions to get a result instead of <c>?</c>. Use it when all of them
    /// depend only on the user. The result is still <c>?</c> when a function reads the request or throws.
    /// </summary>
    public AccessMatrixBuilder EvaluateAssertions() => EvaluateRequirement<AssertionRequirement>();

    /// <summary>Leaves out the endpoints with this route template, e.g. <c>/users/{id}</c>.</summary>
    /// <param name="path">The whole template as shown in the matrix, without the HTTP method. Case is ignored.</param>
    public AccessMatrixBuilder Exclude(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        var template = "/" + path.Trim('/');
        return Exclude(endpoint => EndpointReader.GetPath(endpoint).Equals(template, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Leaves out the endpoints that match the predicate.</summary>
    /// <param name="predicate">Returns true for an endpoint to leave out.</param>
    public AccessMatrixBuilder Exclude(Func<RouteEndpoint, bool> predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);

        _exclusions.Add(predicate);
        return this;
    }

    /// <summary>Replaces the path in a row, e.g. when an API version comes from a header.</summary>
    /// <param name="getLabel">Returns the new text, or null to keep the default one.</param>
    public AccessMatrixBuilder Label(Func<RouteEndpoint, string?> getLabel)
    {
        ArgumentNullException.ThrowIfNull(getLabel);

        _getCustomLabel = getLabel;
        return this;
    }

    /// <summary>
    /// Says whether the test runs on a build server, where the approved file is never overwritten.
    /// By default the library checks the environment variables of popular build servers.
    /// </summary>
    /// <param name="isCI">True on a build server.</param>
    public AccessMatrixBuilder RunsInCI(bool isCI = true)
    {
        _isCI = isCI;
        return this;
    }

    /// <summary>Reads the endpoints and evaluates every profile. Endpoint code is not executed.</summary>
    public async Task<AccessMatrixResult> BuildAsync()
    {
        if (_profiles.Count == 0)
        {
            throw new InvalidOperationException("Add at least one profile, e.g. .Anonymous() or .Role(\"Admin\").");
        }

        return await BuildAsync([.. _profiles]);
    }

    /// <summary>
    /// Compares the matrix with <c>{file}.{test}.approved.txt</c> next to the test. When the file is missing or
    /// different, writes <c>.received.txt</c> and fails. Set <c>WHOCANCALL_UPDATE=1</c> to approve the new matrix.
    /// </summary>
    /// <param name="directory">
    /// The directory of the files. Needed when the build replaces source paths, as deterministic builds do.
    /// </param>
    /// <param name="sourceFile">Filled in by the compiler.</param>
    /// <param name="testName">Filled in by the compiler.</param>
    /// <exception cref="AccessMatrixException">The matrix is not approved.</exception>
    public async Task VerifyAsync(
        string? directory = null, [CallerFilePath] string sourceFile = "", [CallerMemberName] string testName = "")
    {
        // The path was written by the compiler, maybe on another operating system.
        var separator = sourceFile.LastIndexOfAny(['/', '\\']);
        directory ??= sourceFile[..Math.Max(separator, 0)];
        if (!Directory.Exists(directory))
        {
            throw new DirectoryNotFoundException(
                $"The directory '{directory}' does not exist. Pass an existing one: .VerifyAsync(directory: ...).");
        }

        var name = $"{Path.GetFileNameWithoutExtension(sourceFile[(separator + 1)..])}.{testName}";
        var isCI = _isCI ?? ApprovalSettings.IsCI(Environment.GetEnvironmentVariable);
        var updateRequested = ApprovalSettings.IsUpdateRequested(Environment.GetEnvironmentVariable);

        await new ApprovedFile(directory, name, isCI, updateRequested).VerifyAsync(await BuildAsync());
    }

    /// <summary>
    /// Fails when nobody decided who can call an endpoint: it has no authorization metadata, no
    /// <c>[AllowAnonymous]</c>, no <c>AuthorizeFilter</c>, and the application has no <c>FallbackPolicy</c>.
    /// </summary>
    /// <param name="strict">
    /// Requires a decision on the endpoint, its controller or its group.
    /// <c>FallbackPolicy</c> and a global <c>AuthorizeFilter</c> are not enough.
    /// </param>
    /// <exception cref="AccessMatrixException">At least one endpoint has no decision.</exception>
    public async Task AssertEveryEndpointIsDecidedAsync(bool strict = false)
    {
        var required = strict ? AccessDecision.Explicit : AccessDecision.Global;
        var undecided = (await BuildAsync([])).Rows
            .Where(row => row.Decision < required)
            // An application can have hundreds of static files, and one decision covers all of them.
            .Select(row => row.IsStaticAsset ? $"  {TextTable.StaticFilesLabel}\n" : $"  {row.Method} {row.Label}\n")
            .Distinct()
            .ToList();
        if (undecided.Count == 0)
        {
            return;
        }

        throw new AccessMatrixException(
            $"Endpoints without {(strict ? "their own" : "an")} access decision: {undecided.Count}\n\n"
            + string.Concat(undecided)
            + "\nAdd [Authorize] or [AllowAnonymous], or leave the endpoint out with .Exclude(...).");
    }

    private async Task<AccessMatrixResult> BuildAsync(IReadOnlyList<AccessProfile> profiles)
    {
        var endpoints = EndpointReader.Read(_services.GetRequiredService<EndpointDataSource>());
        if (endpoints.Count == 0)
        {
            throw new InvalidOperationException("The application has no endpoints. Start it before building the matrix.");
        }

        await using var scope = _services.CreateAsyncScope();
        await EnsureSchemesExistAsync(scope.ServiceProvider, profiles);
        var evaluator = new AccessEvaluator(scope.ServiceProvider, _userRequirementTypes);
        var policyProvider = scope.ServiceProvider.GetService<IAuthorizationPolicyProvider>();
        var hasFallbackPolicy = policyProvider is not null && await policyProvider.GetFallbackPolicyAsync() is not null;

        var rows = new List<(Endpoint, AccessRow)>();
        foreach (var endpoint in endpoints.Where(endpoint => !_exclusions.Any(isExcluded => isExcluded(endpoint))))
        {
            var evaluation = await evaluator.EvaluateAsync(endpoint, profiles);
            var label = _getCustomLabel(endpoint)?.ReplaceLineEndings(" ") ?? EndpointReader.GetLabel(endpoint);
            rows.AddRange(EndpointReader.GetMethods(endpoint).Select(method => ((Endpoint)endpoint, new AccessRow
            {
                Method = method,
                Label = label,
                Results = evaluation.Results,
                UnknownReasons = evaluation.UnknownReasons,
                Decision = DecisionReader.Read(endpoint, hasFallbackPolicy),
                IsStaticAsset = EndpointReader.IsStaticAsset(endpoint),
            })));
        }

        return new AccessMatrixResult(profiles, UniqueLabels.Apply(rows));
    }

    /// <summary>A typo in the test would make the caller anonymous everywhere.</summary>
    private static async Task EnsureSchemesExistAsync(IServiceProvider services, IReadOnlyList<AccessProfile> profiles)
    {
        var schemes = new Schemes(services, services.GetService<IAuthenticationSchemeProvider>());
        foreach (var profile in profiles)
        {
            foreach (var scheme in profile.Schemes)
            {
                if (!await schemes.ExistsAsync(scheme))
                {
                    throw new InvalidOperationException(
                        $"The profile '{profile.Name}' uses the authentication scheme '{scheme}', which is not registered.");
                }
            }
        }
    }

    private AccessMatrixBuilder Add(AccessProfile profile)
    {
        if (_profiles.Any(existing => existing.Name == profile.Name))
        {
            throw new ArgumentException($"The profile '{profile.Name}' was already added.");
        }

        _profiles.Add(profile);
        return this;
    }
}
