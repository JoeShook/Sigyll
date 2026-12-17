using Shouldly;
using Sigyll.Common.Services;

namespace Sigyll.Signing.Tests;

public class BuildInfoTests
{
    private static readonly DateTime Built = new(2026, 12, 17, 0, 7, 30, DateTimeKind.Utc);

    [Fact]
    public void Summary_NamesTheRevisionAndWhenItWasBuilt()
    {
        new BuildInfo("1.10.0", "9e0643c2a1b4", Built, Built).Summary
            .ShouldBe("1.10.0 (9e0643c2a1b4), built 2026-12-17 00:07 UTC");
    }

    [Fact]
    public void AFullCommitId_IsShortened_AndATagIsKept()
    {
        new BuildInfo("1.10.0", "9e0643c2a1b4d5e6f708192a3b4c5d6e7f809102", null, Built).RevisionText.ShouldBe("9e0643c2a1b4");
        new BuildInfo("1.10.0", "v1.4.0-release-candidate", null, Built).RevisionText.ShouldBe("v1.4.0-release-candidate");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void WithoutARevision_ItIsALocalBuild(string? revision)
    {
        new BuildInfo("1.10.0", revision, null, Built).Summary.ShouldBe("1.10.0 (local build)");
        new BuildInfo("1.10.0", revision, null, Built).StartedText.ShouldBe("2026-12-17 00:07 UTC");
    }

    [Theory]
    [InlineData("1.10.0", "1.10.0")]
    [InlineData("1.10.0+bddff5c1115f0a", "1.10.0")]
    [InlineData("2.0.0-rc.1+abc", "2.0.0-rc.1")]
    [InlineData(null, "unknown")]
    public void TheVersion_DropsBuildMetadata(string? informational, string expected)
    {
        BuildInfo.VersionOf(informational).ShouldBe(expected);
    }

    [Fact]
    public void TheRunningBuild_CarriesTheRepositoryVersion()
    {
        // Directory.Build.props sets it for every project; a build that lost it would read 1.0.0.
        System.Version.TryParse(BuildInfo.Current.Version.Split('-')[0], out var version).ShouldBeTrue();
        version!.ShouldBeGreaterThanOrEqualTo(new System.Version(1, 10, 0));
    }
}
