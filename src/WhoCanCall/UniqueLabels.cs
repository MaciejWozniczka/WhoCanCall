using Microsoft.AspNetCore.Http;

namespace WhoCanCall;

/// <summary>Makes sure that two different endpoints never look the same in the matrix.</summary>
internal static class UniqueLabels
{
    public static IReadOnlyList<AccessRow> Apply(IEnumerable<(Endpoint Endpoint, AccessRow Row)> rows)
    {
        var unique = rows
            .GroupBy(item => (item.Row.Method, item.Row.Label))
            .SelectMany(group => MakeUnique([.. group]))
            .ToList();

        var duplicate = unique.GroupBy(row => (row.Method, row.Label)).FirstOrDefault(group => group.Count() > 1);
        if (duplicate is not null)
        {
            throw new AccessMatrixException(
                $"{duplicate.Count()} endpoints look the same: {duplicate.Key.Method} {duplicate.Key.Label}. "
                + "Tell them apart with .Label(endpoint => ...) or .WithDisplayName(...).");
        }

        return unique;
    }

    private static IEnumerable<AccessRow> MakeUnique(IReadOnlyList<(Endpoint Endpoint, AccessRow Row)> group)
    {
        // A static file has one endpoint for each compression, all with the same path.
        if (group.Count == 1 || (group.All(item => item.Row.IsStaticAsset) && group.DistinctBy(GetOutcome).Count() == 1))
        {
            return [group[0].Row];
        }

        return group.Select(item => item.Row with { Label = $"{item.Row.Label} [{item.Endpoint.DisplayName}]" });
    }

    private static string GetOutcome((Endpoint Endpoint, AccessRow Row) item) =>
        string.Join('|', [.. item.Row.Results, .. item.Row.UnknownReasons, item.Row.Decision]);
}
