using System.Text;

namespace WhoCanCall;

/// <summary>Shows a matrix, and optionally what changed, in GitHub Flavored Markdown.</summary>
internal static class MarkdownReport
{
    private const string Title = "### Who can call which endpoint";

    public static string Create(TextTable matrix, string? previous)
    {
        var table = CreateTable(matrix);
        if (previous is null)
        {
            return $"{Title}\n\n{table}";
        }

        // The table can have hundreds of rows, and a reviewer looks for the changes.
        return $"{Title}\n\n{DescribeChanges(matrix, previous.ReplaceLineEndings("\n"))}\n"
            + $"<details><summary>All endpoints ({matrix.Rows.Count})</summary>\n\n{table}\n</details>\n";
    }

    private static string DescribeChanges(TextTable matrix, string previous)
    {
        if (string.IsNullOrWhiteSpace(previous))
        {
            return "This is the first access matrix.\n";
        }

        if (previous == matrix.ToText())
        {
            return "Access has not changed.\n";
        }

        // A label is application text. Inside a longer fence it cannot end the block.
        var changes = MatrixDiff.Describe(previous, matrix);
        var fence = new string('`', Math.Max(3, LongestBacktickRun(changes) + 1));
        return $"{fence}text\n{changes}{fence}\n";
    }

    private static string CreateTable(TextTable matrix)
    {
        var text = new StringBuilder();
        AppendRow(text, ["Endpoint", .. matrix.Profiles.Select(Escape), "Note"]);
        AppendRow(text, Enumerable.Repeat("---", matrix.Profiles.Count + 2));
        foreach (var row in matrix.Rows)
        {
            AppendRow(text, [Escape(MatrixDiff.Normalize(row.Label)), .. row.Cells, Escape(row.Note)]);
        }

        return text.ToString();
    }

    private static void AppendRow(StringBuilder text, IEnumerable<string> cells) =>
        text.Append("| ").AppendJoin(" | ", cells).Append(" |\n");

    /// <summary>Escapes everything that Markdown or HTML could interpret, e.g. <c>|</c>, <c>*</c> and <c>@</c>.</summary>
    private static string Escape(string text)
    {
        var escaped = new StringBuilder(text.Length);
        foreach (var character in text)
        {
            _ = character switch
            {
                '&' => escaped.Append("&amp;"),
                '<' => escaped.Append("&lt;"),
                '>' => escaped.Append("&gt;"),
                '@' => escaped.Append("&#64;"),
                '#' => escaped.Append("&#35;"),
                '\\' or '`' or '*' or '_' or '[' or ']' or '|' or '~' => escaped.Append('\\').Append(character),
                _ => escaped.Append(character),
            };
        }

        return escaped.ToString();
    }

    private static int LongestBacktickRun(string text)
    {
        var longest = 0;
        var current = 0;
        foreach (var character in text)
        {
            current = character == '`' ? current + 1 : 0;
            longest = Math.Max(longest, current);
        }

        return longest;
    }
}
