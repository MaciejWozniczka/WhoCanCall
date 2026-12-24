using Microsoft.AspNetCore.Builder;

namespace WhoCanCall.Tests;

public sealed class VerifyTests : IDisposable
{
    private const string Name = "VerifyTests.Test";
    private readonly string _directory = Directory.CreateTempSubdirectory("whocancall-").FullName;

    private string Approved => Path.Combine(_directory, $"{Name}.approved.txt");

    private string Received => Path.Combine(_directory, $"{Name}.received.txt");

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task Missing_file_fails_and_writes_received()
    {
        var error = await Assert.ThrowsAsync<AccessMatrixException>(() => CreateFile().VerifyAsync(CreateMatrix(Closed)));

        Assert.StartsWith("There is no approved access matrix yet.", error.Message);
        Assert.Contains("GET /orders  401", error.Message);
        Assert.False(File.Exists(Approved));
        Assert.Equal(CreateMatrix(Closed).ToText(), await File.ReadAllTextAsync(Received));
    }

    [Fact]
    public async Task Same_matrix_passes_and_removes_old_received_file()
    {
        // Git for Windows may change the line endings.
        await File.WriteAllTextAsync(Approved, CreateMatrix(Closed).ToText().Replace("\n", "\r\n"));
        await File.WriteAllTextAsync(Received, "old");

        await CreateFile().VerifyAsync(CreateMatrix(Closed));

        Assert.False(File.Exists(Received));
    }

    [Fact]
    public async Task Change_fails_and_describes_the_difference()
    {
        await File.WriteAllTextAsync(Approved, CreateMatrix(Closed).ToText());

        var error = await Assert.ThrowsAsync<AccessMatrixException>(() => CreateFile().VerifyAsync(CreateMatrix(Open)));

        Assert.Equal(
            $"""
            Access changed for 1 endpoint:

            GET /orders
              Anonymous: 401 -> OK
              User:      403 -> OK
              Decision:  yes -> no decision

            If this is intended, approve the new file: rename .received.txt to .approved.txt,
            or run the test with WHOCANCALL_UPDATE=1.
            Approved: {Approved}
            Received: {Received}
            """.ReplaceLineEndings("\n"),
            error.Message);
        Assert.Equal(CreateMatrix(Closed).ToText(), await File.ReadAllTextAsync(Approved));
        Assert.Equal(CreateMatrix(Open).ToText(), await File.ReadAllTextAsync(Received));
    }

    [Fact]
    public async Task Update_approves_the_new_matrix()
    {
        await CreateFile(updateRequested: true).VerifyAsync(CreateMatrix(Closed));
        await CreateFile(updateRequested: true).VerifyAsync(CreateMatrix(Open));

        Assert.Equal(CreateMatrix(Open).ToText(), await File.ReadAllTextAsync(Approved));
        Assert.Equal([Approved], Directory.GetFiles(_directory));
    }

    [Fact]
    public async Task Approved_file_is_never_written_in_CI()
    {
        var file = CreateFile(isCI: true, updateRequested: true);

        await Assert.ThrowsAsync<AccessMatrixException>(() => file.VerifyAsync(CreateMatrix(Closed)));

        Assert.False(File.Exists(Approved));
    }

    [Fact]
    public async Task Builder_names_the_file_after_the_test()
    {
        await using var app = await MatrixTestApp.StartAsync(app => app.MapGet("/", () => ""));
        var matrix = AccessMatrix.For(app.Services).Anonymous().RunsInCI();

        await Assert.ThrowsAsync<AccessMatrixException>(() => matrix.VerifyAsync(_directory));
        await Assert.ThrowsAsync<AccessMatrixException>(
            () => matrix.VerifyAsync(_directory, @"C:\src\MyTests.cs", "Access"));

        Assert.Equal(
            ["MyTests.Access.received.txt", $"VerifyTests.{nameof(Builder_names_the_file_after_the_test)}.received.txt"],
            Directory.GetFiles(_directory).Select(Path.GetFileName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Source_path_replaced_by_the_build_gives_a_helpful_error()
    {
        await using var app = await MatrixTestApp.StartAsync(app => app.MapGet("/", () => ""));

        var error = await Assert.ThrowsAsync<DirectoryNotFoundException>(
            () => AccessMatrix.For(app.Services).Anonymous().VerifyAsync(sourceFile: "/_/tests/MyTests.cs"));

        Assert.Contains("VerifyAsync(directory:", error.Message);
    }

    [Theory]
    [InlineData(true, "CI=true")]
    [InlineData(true, "TF_BUILD=True")]
    [InlineData(true, "TEAMCITY_VERSION=2026.1")]
    [InlineData(true, "BUILD_ID=5", "BUILD_URL=http://jenkins/5")]
    [InlineData(false, "BUILD_ID=5")]
    [InlineData(false, "CI=false")]
    [InlineData(false)]
    public void CI_is_detected_by_environment_variables(bool expected, params string[] variables)
    {
        var environment = variables.Select(variable => variable.Split('=')).ToDictionary(pair => pair[0], pair => pair[1]);

        Assert.Equal(expected, ApprovalSettings.IsCI(environment.GetValueOrDefault));
    }

    private static AccessRow Closed => new()
    {
        Method = "GET",
        Label = "/orders",
        Results = [Access.Unauthorized, Access.Forbidden],
        Decision = AccessDecision.Explicit,
    };

    private static AccessRow Open => new()
    {
        Method = "GET",
        Label = "/orders",
        Results = [Access.Allowed, Access.Allowed],
    };

    private static AccessMatrixResult CreateMatrix(AccessRow row) =>
        new([AccessProfile.Anonymous(), AccessProfile.WithRoles(["User"])], [row]);

    private ApprovedFile CreateFile(bool isCI = false, bool updateRequested = false) =>
        new(_directory, Name, isCI, updateRequested);
}
