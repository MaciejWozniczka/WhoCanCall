namespace WhoCanCall;

/// <summary>The access matrix as an object. Use <see cref="ToText"/> for the text form.</summary>
public sealed class AccessMatrixResult
{
    internal AccessMatrixResult(IReadOnlyList<AccessProfile> profiles, IEnumerable<AccessRow> rows)
    {
        Profiles = profiles;
        Rows =
        [
            .. rows
                .OrderBy(row => row.Label, StringComparer.Ordinal)
                .ThenBy(row => row.Method, StringComparer.Ordinal),
        ];
    }

    /// <summary>The columns.</summary>
    public IReadOnlyList<AccessProfile> Profiles { get; }

    /// <summary>All rows, sorted by label and method. Static files are collapsed only in the text.</summary>
    public IReadOnlyList<AccessRow> Rows { get; }

    /// <summary>Renders the matrix as plain text with <c>\n</c> line endings on every platform.</summary>
    public string ToText() => TextTable.From(this).ToText();
}
