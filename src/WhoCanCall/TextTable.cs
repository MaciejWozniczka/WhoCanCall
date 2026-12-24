using System.Text;
using System.Text.RegularExpressions;

namespace WhoCanCall;

/// <summary>One line of the text form: an endpoint, a cell for every profile and a note.</summary>
internal sealed record TextRow(string Label, IReadOnlyList<string> Cells, string Note);

/// <summary>The text form of a matrix. It can also be read back, to describe what changed.</summary>
internal sealed partial class TextTable
{
    public const string StaticFilesLabel = "[static files]";

    private const string LabelHeader = "Endpoint";
    private const string ColumnGap = "  ";

    private TextTable(IReadOnlyList<string> profiles, IReadOnlyList<TextRow> rows)
    {
        Profiles = profiles;
        Rows = rows;
    }

    public IReadOnlyList<string> Profiles { get; }

    public IReadOnlyList<TextRow> Rows { get; }

    public static TextTable From(AccessMatrixResult matrix)
    {
        // The most common outcome among static files is one row; files that differ stay visible.
        var collapsed = matrix.Rows
            .Where(row => row.IsStaticAsset)
            .GroupBy(row => (Cells: string.Join(' ', ToCells(row)), Note: ToNote(row)))
            .OrderByDescending(group => group.Count())
            .ThenBy(group => group.Key.Cells, StringComparer.Ordinal)
            .ThenBy(group => group.Key.Note, StringComparer.Ordinal)
            .FirstOrDefault()?.ToHashSet() ?? [];

        var visible = matrix.Rows.Where(row => !collapsed.Contains(row)).ToList();
        var methodWidth = visible.Select(row => row.Method.Length).DefaultIfEmpty(0).Max();
        var rows = visible
            .Select(row => new TextRow(ToLine($"{row.Method.PadRight(methodWidth)} {row.Label}"), ToCells(row), ToNote(row)))
            .ToList();

        if (collapsed.FirstOrDefault() is { } file)
        {
            rows.Add(new TextRow(StaticFilesLabel, ToCells(file), ToNote(file)));
        }

        return new TextTable([.. matrix.Profiles.Select(profile => profile.Name)], rows);
    }

    /// <summary>Reads the output of <see cref="ToText"/>. Returns null when the text has another format.</summary>
    public static TextTable? TryParse(string text)
    {
        var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0 || !lines[0].StartsWith(LabelHeader, StringComparison.Ordinal))
        {
            return null;
        }

        // Cells start under their header. Names cannot contain the gap, so the header is unambiguous.
        var headers = HeaderName().Matches(lines[0]).Skip(1).ToList();
        if (headers.Count == 0)
        {
            return null;
        }

        var rows = new List<TextRow>();
        foreach (var line in lines.Skip(1))
        {
            if (line.Length <= headers[^1].Index)
            {
                return null;
            }

            var cells = headers.Select(header => line[header.Index..].Split(' ', 2)[0]).ToList();
            var note = line[(headers[^1].Index + cells[^1].Length)..].Trim();
            rows.Add(new TextRow(line[..headers[0].Index].TrimEnd(), cells, note));
        }

        return new TextTable([.. headers.Select(header => header.Value)], rows);
    }

    public string ToText()
    {
        var lines = Rows
            .Select(row => (string[])[row.Label, .. row.Cells, row.Note])
            .Prepend([LabelHeader, .. Profiles, string.Empty])
            .ToList();
        var widths = Enumerable.Range(0, Profiles.Count + 2)
            .Select(column => lines.Max(line => line[column].Length))
            .ToList();

        var text = new StringBuilder();
        foreach (var line in lines)
        {
            var padded = line.Select((cell, column) => cell.PadRight(widths[column]));
            text.Append(string.Join(ColumnGap, padded).TrimEnd()).Append('\n');
        }

        return text.ToString();
    }

    private static string[] ToCells(AccessRow row) => [.. row.Results.Select(ToSymbol)];

    public static string ToSymbol(Access access) => access switch
    {
        Access.Allowed => "OK",
        Access.Unauthorized => "401",
        Access.Forbidden => "403",
        _ => "?",
    };

    private static string ToNote(AccessRow row)
    {
        var decision = row.Decision == AccessDecision.None ? "(no decision)" : string.Empty;
        var unknown = row.UnknownReasons.Count > 0
            ? $"(unknown: {string.Join(", ", row.UnknownReasons)})"
            : string.Empty;
        return ToLine($"{decision} {unknown}".Trim());
    }

    /// <summary>Names come from the application. With a line break in one, a row could look like another endpoint.</summary>
    private static string ToLine(string text) => text.ReplaceLineEndings(" ");

    [GeneratedRegex(@"\S+(?: \S+)*")]
    private static partial Regex HeaderName();
}
