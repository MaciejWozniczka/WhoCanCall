namespace WhoCanCall;

/// <summary>Reads what the environment says about approving files.</summary>
internal static class ApprovalSettings
{
    public const string UpdateVariable = "WHOCANCALL_UPDATE";

    public static bool IsUpdateRequested(Func<string, string?> getVariable) => IsOn(getVariable(UpdateVariable));

    public static bool IsCI(Func<string, string?> getVariable) =>
        IsOn(getVariable("CI"))                                     // GitHub Actions, GitLab, AppVeyor and others
        || IsOn(getVariable("TF_BUILD"))                            // Azure Pipelines
        || IsOn(getVariable("TEAMCITY_VERSION"))
        || (IsOn(getVariable("BUILD_ID")) && IsOn(getVariable("BUILD_URL"))); // Jenkins

    private static bool IsOn(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value != "0" && !value.Equals("false", StringComparison.OrdinalIgnoreCase);
}
