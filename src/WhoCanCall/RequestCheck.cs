using System.Net;

namespace WhoCanCall;

/// <summary>Compares certain results of the matrix with the answers to real requests.</summary>
internal sealed class RequestCheck(HttpClient client, AccessRequestsBuilder options)
{
    /// <summary>Returns a description of the differences, or an empty text.</summary>
    public async Task<string> FindDifferencesAsync(
        PlannedRequest planned, IReadOnlyList<Access> expected, IReadOnlyList<AccessProfile> profiles)
    {
        if (expected.All(access => access == Access.Unknown))
        {
            return "  Every result is ?, so there is nothing to compare.\n";
        }

        var differences = new List<string>();
        for (var i = 0; i < profiles.Count; i++)
        {
            if (expected[i] == Access.Unknown)
            {
                continue;
            }

            var (actual, answer) = await SendAsync(planned, profiles[i]);
            if (actual != expected[i])
            {
                differences.Add($"  {profiles[i].Name}: {TextTable.ToSymbol(expected[i])} in the matrix, {answer}\n");
            }
        }

        return string.Concat(differences);
    }

    private async Task<(Access Access, string Answer)> SendAsync(PlannedRequest planned, AccessProfile profile)
    {
        using var request = new HttpRequestMessage(planned.Method, planned.Url) { Content = planned.CreateContent?.Invoke() };
        if (profile.IsAuthenticated)
        {
            var signInAsync = options.SignInAsync ?? throw new InvalidOperationException(
                $"Say how the profile '{profile.Name}' signs in: .SignIn((request, profile) => ...).");
            await signInAsync(request, profile);
        }

        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        var status = $"HTTP {(int)response.StatusCode}";
        if (response.RequestMessage?.RequestUri is { IsAbsoluteUri: true } finalUrl
            && finalUrl.AbsolutePath != new Uri(finalUrl, planned.Url).AbsolutePath)
        {
            // The status belongs to another page, usually the login page.
            return (Access.Unknown, $"{status} after a redirect. Use a client that does not follow redirects");
        }

        var access = options.CustomReader(response) ?? Read(response.StatusCode);
        return (access, access == Access.Unknown ? $"{status}, which does not say who has access" : $"{status} in reality");
    }

    /// <summary>Other codes can come from routing, a limiter or an error before authorization.</summary>
    private static Access Read(HttpStatusCode statusCode) => statusCode switch
    {
        HttpStatusCode.Unauthorized => Access.Unauthorized,
        HttpStatusCode.Forbidden => Access.Forbidden,
        >= HttpStatusCode.OK and < HttpStatusCode.MultipleChoices => Access.Allowed,
        HttpStatusCode.BadRequest or HttpStatusCode.NotFound or HttpStatusCode.Conflict
            or HttpStatusCode.UnprocessableEntity => Access.Allowed,
        _ => Access.Unknown,
    };
}
