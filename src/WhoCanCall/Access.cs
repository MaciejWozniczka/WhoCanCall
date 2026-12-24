namespace WhoCanCall;

/// <summary>The outcome of authorization for one profile on one endpoint.</summary>
public enum Access
{
    /// <summary>The result cannot be determined without a real request. Shown as <c>?</c>.</summary>
    Unknown = 0,

    /// <summary>Authorization lets the request through. This does not mean HTTP 200.</summary>
    Allowed,

    /// <summary>An anonymous user is rejected (challenge). Shown as <c>401</c>.</summary>
    Unauthorized,

    /// <summary>A signed-in user lacks permission (forbid). Shown as <c>403</c>.</summary>
    Forbidden,
}
