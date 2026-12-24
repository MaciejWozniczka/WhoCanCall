namespace WhoCanCall;

/// <summary>Compares a matrix with the file approved by the team.</summary>
internal sealed class ApprovedFile(string directory, string name, bool isCI, bool updateRequested)
{
    private readonly string _approvedPath = Path.Combine(directory, $"{name}.approved.txt");
    private readonly string _receivedPath = Path.Combine(directory, $"{name}.received.txt");

    public async Task VerifyAsync(AccessMatrixResult matrix)
    {
        var current = TextTable.From(matrix);
        var text = current.ToText();
        var approvedText = File.Exists(_approvedPath)
            // Git may check the file out with Windows line endings.
            ? (await File.ReadAllTextAsync(_approvedPath)).ReplaceLineEndings("\n")
            : null;

        if (approvedText == text)
        {
            File.Delete(_receivedPath);
            return;
        }

        if (updateRequested && !isCI)
        {
            await WriteAsync(_approvedPath, text);
            File.Delete(_receivedPath);
            return;
        }

        await WriteAsync(_receivedPath, text);

        var description = approvedText is null
            ? $"There is no approved access matrix yet. The current one is:\n\n{text}"
            : MatrixDiff.Describe(approvedText, current);
        throw new AccessMatrixException($"{description}\n{GetInstructions()}");
    }

    private string GetInstructions()
    {
        var files = $"Approved: {_approvedPath}\nReceived: {_receivedPath}";
        return isCI
            ? $"If this is intended, approve the new file on your computer and commit it.\n{files}"
            : $"""
               If this is intended, approve the new file: rename .received.txt to .approved.txt,
               or run the test with {ApprovalSettings.UpdateVariable}=1.
               {files}
               """.ReplaceLineEndings("\n");
    }

    /// <summary>Tests for several target frameworks may write the same file at the same time.</summary>
    private static async Task WriteAsync(string path, string text)
    {
        var temporaryPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllTextAsync(temporaryPath, text);
            File.Move(temporaryPath, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }
}
