namespace WhoCanCall;

/// <summary>Access changed, or a rule about access is broken. Test frameworks report it as a failed test.</summary>
public sealed class AccessMatrixException : Exception
{
    internal AccessMatrixException(string message) : base(message)
    {
    }
}
