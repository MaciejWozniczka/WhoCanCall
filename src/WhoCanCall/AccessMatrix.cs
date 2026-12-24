namespace WhoCanCall;

/// <summary>Entry point: who can call which endpoint?</summary>
public static class AccessMatrix
{
    /// <summary>Starts a matrix for a running application.</summary>
    /// <param name="services">The root services of the started application, e.g. <c>factory.Services</c>.</param>
    public static AccessMatrixBuilder For(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        return new AccessMatrixBuilder(services);
    }
}
