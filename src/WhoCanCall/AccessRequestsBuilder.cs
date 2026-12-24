namespace WhoCanCall;

/// <summary>Lists the real requests that check the matrix, and says how a caller signs in.</summary>
public sealed class AccessRequestsBuilder
{
    private readonly List<PlannedRequest> _requests = [];

    internal AccessRequestsBuilder()
    {
    }

    internal IReadOnlyList<PlannedRequest> Requests => _requests;

    internal Func<HttpRequestMessage, AccessProfile, Task>? SignInAsync { get; private set; }

    internal Func<HttpResponseMessage, Access?> CustomReader { get; private set; } = _ => null;

    /// <summary>Adds credentials to a request, e.g. a token with the claims of the profile.</summary>
    /// <param name="signIn">Called before each request of a signed-in profile.</param>
    public AccessRequestsBuilder SignIn(Action<HttpRequestMessage, AccessProfile> signIn)
    {
        ArgumentNullException.ThrowIfNull(signIn);

        return SignIn((request, profile) =>
        {
            signIn(request, profile);
            return Task.CompletedTask;
        });
    }

    /// <summary>Adds credentials to a request, e.g. a token returned by the login endpoint.</summary>
    /// <param name="signIn">Called before each request of a signed-in profile.</param>
    public AccessRequestsBuilder SignIn(Func<HttpRequestMessage, AccessProfile, Task> signIn)
    {
        ArgumentNullException.ThrowIfNull(signIn);

        SignInAsync = signIn;
        return this;
    }

    /// <summary>Sends a GET request as every profile.</summary>
    /// <param name="url">A real address on the application, e.g. <c>/orders/1</c>.</param>
    public AccessRequestsBuilder Get(string url) => Send(HttpMethod.Get, url);

    /// <summary>Sends a request as every profile. The endpoint runs for everyone who has access.</summary>
    /// <param name="method">The HTTP method.</param>
    /// <param name="url">A real address on the application, e.g. <c>/orders/1</c>.</param>
    /// <param name="createContent">Creates the body. Called once for each request.</param>
    public AccessRequestsBuilder Send(HttpMethod method, string url, Func<HttpContent>? createContent = null)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(url);
        if (!url.StartsWith('/') || url.StartsWith("//", StringComparison.Ordinal))
        {
            throw new ArgumentException("Use an address on the application that starts with a single slash.", nameof(url));
        }

        _requests.Add(new PlannedRequest(method, url, createContent));
        return this;
    }

    /// <summary>
    /// Explains answers that a status code does not, e.g. a redirect to a login page. Without it, 401 and 403 are
    /// rejections, 2xx, 400, 404, 409 and 422 mean that the caller has access, and anything else is an error.
    /// </summary>
    /// <param name="read">Returns what the answer means, or null to use the status code.</param>
    public AccessRequestsBuilder ReadResponse(Func<HttpResponseMessage, Access?> read)
    {
        ArgumentNullException.ThrowIfNull(read);

        CustomReader = read;
        return this;
    }
}

/// <summary>One address to call as every profile.</summary>
internal sealed record PlannedRequest(HttpMethod Method, string Url, Func<HttpContent>? CreateContent)
{
    public string Path => Url.Split('?', '#')[0];

    public override string ToString() => $"{Method} {Url}";
}
