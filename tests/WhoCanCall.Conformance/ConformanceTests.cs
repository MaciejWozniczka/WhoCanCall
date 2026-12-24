namespace WhoCanCall.Conformance;

/// <summary>Compares the matrix with the answers of a real application.</summary>
public sealed class ConformanceTests
{
    public static TheoryData<string> CaseIds => ToTheoryData(Cases.All);

    public static TheoryData<string> KnownLimitationIds => ToTheoryData(Cases.KnownLimitations);

    [Theory]
    [MemberData(nameof(CaseIds))]
    public async Task Matrix_matches_real_response(string id)
    {
        var testCase = Cases.All.Single(item => item.Id == id);
        await using var app = await ConformanceApp.StartAsync(testCase);

        await AssertExpectedAsync(app, testCase);

        var actual = await SendAllAsync(app);
        var witness = testCase.Witness is null ? actual : await SendAllAsync(app, testCase.WitnessHeader);
        if (testCase.Witness is not null)
        {
            Assert.Equal(testCase.Witness, string.Join(' ', witness));
        }

        for (var i = 0; i < app.Profiles.Count; i++)
        {
            var calculated = ToSymbol(app.Row.Results[i]);
            if (calculated != "?")
            {
                // The most important rule: a certain result is true, whatever else the request contains.
                Assert.Equal(actual[i], calculated);
                Assert.True(
                    testCase.WitnessHeader.Name != TestAuthHandler.FlagHeader || witness[i] == calculated,
                    $"{app.Profiles[i].Name}: {calculated} changes to {witness[i]} with the witness header.");
                continue;
            }

            Assert.True(
                actual[i] != witness[i] || testCase.Conservative is not null,
                $"{app.Profiles[i].Name}: \"?\" has neither a witness nor an explanation.");
        }
    }

    /// <summary>If one of these fails because the library got better, update the README too.</summary>
    [Theory]
    [MemberData(nameof(KnownLimitationIds))]
    public async Task Known_limitation_has_not_changed(string id)
    {
        var testCase = Cases.KnownLimitations.Single(item => item.Id == id);
        await using var app = await ConformanceApp.StartAsync(testCase);

        await AssertExpectedAsync(app, testCase);
    }

    private static async Task AssertExpectedAsync(ConformanceApp app, ConformanceCase testCase)
    {
        Assert.Equal(testCase.Matrix, string.Join(' ', app.Row.Results.Select(ToSymbol)));
        Assert.Equal(testCase.Reasons, string.Join(", ", app.Row.UnknownReasons));
        if (testCase.Evaluate is null)
        {
            Assert.Equal(0, app.ExecutedUserCode);
        }

        Assert.Equal(testCase.Actual ?? testCase.Matrix, string.Join(' ', await SendAllAsync(app)));
    }

    private static async Task<List<string>> SendAllAsync(
        ConformanceApp app, (string Name, string Value)? header = null)
    {
        var outcomes = new List<string>();
        foreach (var profile in app.Profiles)
        {
            outcomes.Add(await app.SendAsync(profile, header));
        }

        return outcomes;
    }

    private static string ToSymbol(Access access) => access switch
    {
        Access.Allowed => "OK",
        Access.Unauthorized => "401",
        Access.Forbidden => "403",
        _ => "?",
    };

    private static TheoryData<string> ToTheoryData(IEnumerable<ConformanceCase> cases)
    {
        var data = new TheoryData<string>();
        foreach (var item in cases)
        {
            data.Add(item.Id);
        }

        return data;
    }
}
