namespace WhoCanCall;

/// <summary>Says whether somebody decided who can call an endpoint.</summary>
public enum AccessDecision
{
    /// <summary>Nobody decided. The endpoint is open by default.</summary>
    None = 0,

    /// <summary>The decision comes from <c>FallbackPolicy</c> or a global <c>AuthorizeFilter</c>.</summary>
    Global,

    /// <summary>The decision is on the endpoint, its controller or its group.</summary>
    Explicit,
}
