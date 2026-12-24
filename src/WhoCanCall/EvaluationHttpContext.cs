using System.Collections;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace WhoCanCall;

/// <summary>
/// What the application's handlers see instead of a real request: a user, services and an endpoint. There is no
/// request behind it, so it notices when somebody reads one. The result then depends on more than the user.
/// </summary>
internal sealed class EvaluationHttpContext : HttpContext
{
    private readonly DefaultHttpContext _empty = new();

    public EvaluationHttpContext(ClaimsPrincipal user, IServiceProvider services, Endpoint endpoint)
    {
        User = user;
        RequestServices = services;
        _empty.SetEndpoint(endpoint);
        Features = new ObservedFeatures(this);
    }

    /// <summary>Whether something that only a real request can provide was used since the last reset.</summary>
    public bool IsRequestUsed { get; set; }

    public override IFeatureCollection Features { get; }

    public override HttpRequest Request => Observe(_empty.Request);

    public override HttpResponse Response => Observe(_empty.Response);

    public override ConnectionInfo Connection => Observe(_empty.Connection);

    public override WebSocketManager WebSockets => Observe(_empty.WebSockets);

    public override ISession Session
    {
        get => Observe(_empty).Session;
        set => Observe(_empty).Session = value;
    }

    public override ClaimsPrincipal User { get; set; }

    public override IServiceProvider RequestServices { get; set; }

    /// <summary>Not observed, because handlers use it as their own cache.</summary>
    public override IDictionary<object, object?> Items { get; set; } = new Dictionary<object, object?>();

    /// <summary>Not observed, because it is passed to every database call and does not decide about access.</summary>
    public override CancellationToken RequestAborted { get; set; }

    /// <summary>Not observed, because it is only a name for logs.</summary>
    public override string TraceIdentifier { get; set; } = nameof(WhoCanCall);

    public override void Abort() => Observe(_empty);

    private T Observe<T>(T value)
    {
        IsRequestUsed = true;
        return value;
    }

    /// <summary>The endpoint is known, and every other feature belongs to a request.</summary>
    private sealed class ObservedFeatures(EvaluationHttpContext context) : IFeatureCollection
    {
        private IFeatureCollection Inner => context._empty.Features;

        public bool IsReadOnly => false;

        public int Revision => Inner.Revision;

        public object? this[Type key]
        {
            get => key == typeof(IEndpointFeature) ? Inner[key] : context.Observe(Inner[key]);
            set => context.Observe(Inner)[key] = value;
        }

        public TFeature? Get<TFeature>() => (TFeature?)this[typeof(TFeature)];

        public void Set<TFeature>(TFeature? instance) => this[typeof(TFeature)] = instance;

        public IEnumerator<KeyValuePair<Type, object>> GetEnumerator() => context.Observe(Inner).GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
