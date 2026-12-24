using System.Text.RegularExpressions;

namespace WhoCanCall;

/// <summary>Describes in words how access changed between the approved and the current matrix.</summary>
internal static partial class MatrixDiff
{
    public static string Describe(string approvedText, TextTable current)
    {
        if (TextTable.TryParse(approvedText) is not { } approved
            || approved.Rows.DistinctBy(row => Normalize(row.Label)).Count() != approved.Rows.Count)
        {
            return "The approved file is not a valid access matrix.\n";
        }

        var oldRows = approved.Rows.ToDictionary(row => Normalize(row.Label));
        var newRows = current.Rows.ToDictionary(row => Normalize(row.Label));
        var changes = oldRows.Keys.Union(newRows.Keys)
            .Select(label => DescribeRow(
                label, approved.Profiles, oldRows.GetValueOrDefault(label), current.Profiles, newRows.GetValueOrDefault(label)))
            .OfType<string>()
            .ToList();

        var sections = new List<string>();
        AddProfiles(sections, "Profiles added", current.Profiles.Except(approved.Profiles));
        AddProfiles(sections, "Profiles removed", approved.Profiles.Except(current.Profiles));

        if (changes.Count > 0)
        {
            sections.Add($"Access changed for {changes.Count} {(changes.Count == 1 ? "endpoint" : "endpoints")}:\n");
            sections.AddRange(changes);
        }

        return sections.Count > 0 ? string.Join('\n', sections) : "Only the order or the formatting changed.\n";
    }

    private static string? DescribeRow(
        string label, IReadOnlyList<string> oldProfiles, TextRow? oldRow, IReadOnlyList<string> newProfiles, TextRow? newRow)
    {
        // A new or removed column is reported once, not for every endpoint.
        var profiles = newProfiles.Intersect(oldProfiles).ToList();
        var oldValues = GetValues(profiles, oldProfiles, oldRow);
        var newValues = GetValues(profiles, newProfiles, newRow);
        var lines = oldValues.Keys.Union(newValues.Keys)
            .Select(key => (key.Name, Old: oldValues.GetValueOrDefault(key), New: newValues.GetValueOrDefault(key)))
            .Where(line => line.Old != line.New)
            .ToList();
        if (lines.Count == 0)
        {
            return null;
        }

        var suffix = (oldRow, newRow) switch
        {
            (null, _) => " (added)",
            (_, null) => " (removed)",
            _ => string.Empty,
        };
        var width = lines.Max(line => line.Name.Length) + 1;
        return $"{label}{suffix}\n" + string.Concat(lines.Select(line =>
            $"  {$"{line.Name}:".PadRight(width)} {(suffix.Length > 0 ? line.Old ?? line.New : $"{line.Old} -> {line.New}")}\n"));
    }

    /// <summary>A profile can have the same name as a note, so the key says which of them it is.</summary>
    private static Dictionary<(string Name, bool IsProfile), string> GetValues(
        IEnumerable<string> profiles, IReadOnlyList<string> columns, TextRow? row)
    {
        if (row is null)
        {
            return [];
        }

        var values = profiles.ToDictionary(profile => (profile, true), profile => row.Cells[columns.ToList().IndexOf(profile)]);
        var unknown = UnknownNote().Match(row.Note);
        values[("Decision", false)] = row.Note.StartsWith("(no decision)", StringComparison.Ordinal) ? "no decision" : "yes";
        values[("Unknown", false)] = unknown.Success ? unknown.Groups[1].Value : "nothing";
        return values;
    }

    private static void AddProfiles(List<string> sections, string title, IEnumerable<string> profiles)
    {
        var names = string.Join(", ", profiles);
        if (names.Length > 0)
        {
            sections.Add($"{title}: {names}\n");
        }
    }

    /// <summary>The padding after the method depends on other endpoints, so it is not part of the label.</summary>
    public static string Normalize(string label) => MethodPadding().Replace(label, " ", 1);

    [GeneratedRegex(" +")]
    private static partial Regex MethodPadding();

    [GeneratedRegex(@"\(unknown: (.*)\)$")]
    private static partial Regex UnknownNote();
}
