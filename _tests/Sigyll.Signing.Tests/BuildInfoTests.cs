using Shouldly;
using Sigyll.Common.Services;

namespace Sigyll.Signing.Tests;

public class BuildInfoTests
{
    private static readonly DateTime Built = new(2026, 12, 17, 0, 7, 30, DateTimeKind.Utc);

    [Fact]
    public void Summary_NamesTheRevisionAndWhenItWasBuilt()
    {
        new BuildInfo("9e0643c2a1b4", Built, Built).Summary.ShouldBe("9e0643c2a1b4, built 2026-12-17 00:07 UTC");
    }

    [Fact]
    public void AFullCommitId_IsShortened_AndATagIsKept()
    {
        new BuildInfo("9e0643c2a1b4d5e6f708192a3b4c5d6e7f809102", null, Built).RevisionText.ShouldBe("9e0643c2a1b4");
        new BuildInfo("v1.4.0-release-candidate", null, Built).RevisionText.ShouldBe("v1.4.0-release-candidate");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void WithoutARevision_ItIsALocalBuild(string? revision)
    {
        new BuildInfo(revision, null, Built).Summary.ShouldBe("local build");
        new BuildInfo(revision, null, Built).StartedText.ShouldBe("2026-12-17 00:07 UTC");
    }
}
