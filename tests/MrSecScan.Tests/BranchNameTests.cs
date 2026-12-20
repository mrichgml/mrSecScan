using MrSecScan.Server.Ingestion;

namespace MrSecScan.Tests;

public class BranchNameTests
{
    [Theory]
    [InlineData("main", "main")]
    [InlineData("  feature/x  ", "feature/x")]
    [InlineData("//depot/Product/MAIN", "//depot/Product/MAIN")]
    [InlineData("//depot/Product/MAIN/", "//depot/Product/MAIN")]
    [InlineData("//depot/Product/MAIN/...", "//depot/Product/MAIN")]
    [InlineData("//depot/Product/MAIN/.../", "//depot/Product/MAIN")]
    [InlineData("feature/x/", "feature/x/")]
    public void Normalizes_depot_paths_and_leaves_git_branches_alone(string input, string expected) =>
        Assert.Equal(expected, BranchNames.Normalize(input));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("///")]
    public void Empty_names_are_rejected(string? input) =>
        Assert.Null(BranchNames.Normalize(input));

    [Theory]
    [InlineData("//depot/Product/MAIN", "//depot/Product/MAIN/...", true)]
    [InlineData("//depot/Product/MAIN/", "//depot/Product/MAIN", true)]
    [InlineData("//depot/Product/MAIN", "//depot/Product/DEV", false)]
    [InlineData("main", "Main", false)]
    [InlineData("main", "main", true)]
    public void Default_branch_match_uses_the_normalized_name(string left, string right, bool same) =>
        Assert.Equal(same, BranchNames.Same(left, right));
}
