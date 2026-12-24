namespace WhoCanCall.Tests;

/// <summary>The text form, reading it back and describing differences.</summary>
public sealed class TextTests
{
    [Fact]
    public void Notes_follow_the_results()
    {
        var text = CreateMatrix(
            CreateRow("DELETE", "/users/{id}", "401 403"),
            CreateRow("GET", "/health", "OK OK", AccessDecision.None),
            CreateRow("GET", "/reports", "401 ?", AccessDecision.Explicit, "RequireAssertion"),
            CreateRow("GET", "/x", "? ?", AccessDecision.None, "A", "B")).ToText();

        Assert.Equal(
            """
            Endpoint            Anonymous  Sales team
            GET    /health      OK         OK          (no decision)
            GET    /reports     401        ?           (unknown: RequireAssertion)
            DELETE /users/{id}  401        403
            GET    /x           ?          ?           (no decision) (unknown: A, B)

            """.ReplaceLineEndings("\n"),
            text);
    }

    [Fact]
    public void Text_can_be_read_back()
    {
        var text = CreateMatrix(
            CreateRow("GET", "/a  b", "401 ?", AccessDecision.None, "scheme Alt"),
            CreateRow("DELETE", "/c", "OK 403")).ToText();

        Assert.Equal(text, TextTable.TryParse(text)?.ToText());
    }

    [Theory]
    [InlineData("")]
    [InlineData("something else\n")]
    [InlineData("Endpoint\n")]
    [InlineData("Endpoint  Anonymous\nGET /\n")]
    public void Other_text_is_not_a_matrix(string text) => Assert.Null(TextTable.TryParse(text));

    [Fact]
    public void Static_files_with_the_same_results_are_one_row()
    {
        var text = CreateMatrix(
            CreateRow("GET", "/a.css", "OK OK") with { IsStaticAsset = true },
            CreateRow("GET", "/b.css", "OK OK") with { IsStaticAsset = true },
            CreateRow("GET", "/secret.pdf", "401 OK") with { IsStaticAsset = true }).ToText();

        Assert.Equal(
            "Endpoint         Anonymous  Sales team\nGET /secret.pdf  401        OK\n[static files]   OK         OK\n", text);
    }

    [Fact]
    public void Diff_lists_added_removed_and_changed_endpoints()
    {
        var approved = CreateMatrix(
            CreateRow("GET", "/changed", "401 ?", AccessDecision.Explicit, "A"),
            CreateRow("GET", "/removed", "401 403"),
            CreateRow("GET", "/same", "OK OK"));
        var current = CreateMatrix(
            CreateRow("DELETE", "/added", "401 OK"), // The longer method also changes the padding of every row.
            CreateRow("GET", "/changed", "401 ?", AccessDecision.Explicit, "B"),
            CreateRow("GET", "/same", "OK OK"));

        Assert.Equal(
            """
            Access changed for 3 endpoints:

            GET /changed
              Unknown: A -> B

            GET /removed (removed)
              Anonymous:  401
              Sales team: 403
              Decision:   yes
              Unknown:    nothing

            DELETE /added (added)
              Anonymous:  401
              Sales team: OK
              Decision:   yes
              Unknown:    nothing

            """.ReplaceLineEndings("\n"),
            MatrixDiff.Describe(approved.ToText(), TextTable.From(current)));
    }

    [Fact]
    public void Diff_reports_profiles_once()
    {
        var approved = new AccessMatrixResult([AccessProfile.Anonymous()], [CreateRow("GET", "/", "OK")]);

        Assert.Equal(
            "Profiles added: Sales team\n",
            MatrixDiff.Describe(approved.ToText(), TextTable.From(CreateMatrix(CreateRow("GET", "/", "OK OK")))));
    }

    [Theory]
    [InlineData("Endpoint  Anonymous  Sales team\nGET /     OK         OK\n\n", "Only the order or the formatting changed.\n")]
    [InlineData("<<<<<<< HEAD\n", "The approved file is not a valid access matrix.\n")]
    [InlineData(
        "Endpoint  Anonymous  Sales team\nGET /     OK         OK\nGET /     OK         OK\n",
        "The approved file is not a valid access matrix.\n")]
    public void Diff_explains_unusual_files(string approved, string expected) =>
        Assert.Equal(expected, MatrixDiff.Describe(approved, TextTable.From(CreateMatrix(CreateRow("GET", "/", "OK OK")))));

    [Fact]
    public void Diff_shows_changes_of_a_profile_named_like_a_note()
    {
        static AccessMatrixResult Create(string results) => new(
            [AccessProfile.Anonymous(), new AccessProfile("Decision", true, [])], [CreateRow("GET", "/", results)]);

        Assert.Contains("  Decision: 403 -> OK\n", MatrixDiff.Describe(
            Create("401 403").ToText(), TextTable.From(Create("401 OK"))));
    }

    [Fact]
    public void Application_text_cannot_add_a_row()
    {
        var text = CreateMatrix(
            CreateRow("GET", "/a\nGET /b", "OK OK", AccessDecision.Explicit),
            CreateRow("GET", "/c", "401 ?", AccessDecision.Explicit, "missing policy x\r\nGET /d")).ToText();

        Assert.Equal(3, text.TrimEnd('\n').Split('\n').Length);
    }

    [Fact]
    public void Markdown_report_is_a_table()
    {
        var report = CreateMatrix(
            CreateRow("GET", "/a|b/{**path}", "OK ?", AccessDecision.None, "@owner"),
            CreateRow("DELETE", "/c", "401 403")).ToMarkdown();

        Assert.Equal(
            """
            ### Who can call which endpoint

            | Endpoint | Anonymous | Sales team | Note |
            | --- | --- | --- | --- |
            | GET /a\|b/{\*\*path} | OK | ? | (no decision) (unknown: &#64;owner) |
            | DELETE /c | 401 | 403 |  |

            """.ReplaceLineEndings("\n"),
            report);
    }

    [Fact]
    public void Markdown_report_starts_with_changes()
    {
        var previous = CreateMatrix(CreateRow("GET", "/```", "401 403")).ToText().ReplaceLineEndings("\r\n");

        var report = CreateMatrix(CreateRow("GET", "/```", "401 OK")).ToMarkdown(previous);

        Assert.StartsWith(
            """
            ### Who can call which endpoint

            ````text
            Access changed for 1 endpoint:

            GET /```
              Sales team: 403 -> OK
            ````

            <details><summary>All endpoints (1)</summary>

            | Endpoint |
            """.ReplaceLineEndings("\n").TrimEnd('|').TrimEnd(),
            report);
    }

    [Fact]
    public void Markdown_report_without_changes_says_so()
    {
        var matrix = CreateMatrix(CreateRow("GET", "/", "OK OK"));

        Assert.Contains("Access has not changed.", matrix.ToMarkdown(matrix.ToText()));
        Assert.Contains("This is the first access matrix.", matrix.ToMarkdown(""));
    }

    private static AccessMatrixResult CreateMatrix(params AccessRow[] rows) => new(
        [AccessProfile.Anonymous(), new AccessProfileBuilder().WithRole("Sales").Build("Sales team")], rows);

    private static AccessRow CreateRow(
        string method, string label, string results, AccessDecision decision = AccessDecision.Explicit, params string[] reasons) =>
        new()
        {
            Method = method,
            Label = label,
            Decision = decision,
            UnknownReasons = reasons,
            Results = results.Split(' ').Select(symbol => symbol switch
            {
                "OK" => Access.Allowed,
                "401" => Access.Unauthorized,
                "403" => Access.Forbidden,
                _ => Access.Unknown,
            }).ToList(),
        };
}
