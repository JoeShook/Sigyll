#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics;
using System.Text.Json;
using Shouldly;

namespace Sigyll.Signing.Tests;

/// <summary>What the settings files in the repository hold, and which of them leave it in a published app.</summary>
public class CommittedSettingsTests
{
    private static readonly string Root = FindRepositoryRoot();

    [Fact]
    public void NoSettingsFile_HoldsADatabasePassword()
    {
        var files = Directory.GetFiles(Root, "appsettings*.json", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 1 })
            .Concat(Directory.GetFiles(Root, "launchSettings.json", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 2 }))
            .ToList();
        files.Count.ShouldBeGreaterThan(5);

        files.Where(file => File.ReadAllText(file).Contains("Password=", StringComparison.OrdinalIgnoreCase))
            .Select(file => Path.GetRelativePath(Root, file)).ShouldBeEmpty();
    }

    [Theory]
    [InlineData("Sigyll")]
    [InlineData("Sigyll.Portal")]
    public async Task TheDevelopmentSettings_AreNotPublished(string project)
    {
        var start = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var argument in new[] { "msbuild", Path.Combine(Root, project, $"{project}.csproj"), "-getItem:Content" })
            start.ArgumentList.Add(argument);
        using var msbuild = Process.Start(start)!;
        var output = await msbuild.StandardOutput.ReadToEndAsync();
        await msbuild.WaitForExitAsync();
        msbuild.ExitCode.ShouldBe(0, output);

        using var items = JsonDocument.Parse(output);
        var development = items.RootElement.GetProperty("Items").GetProperty("Content").EnumerateArray()
            .Single(item => item.GetProperty("Identity").GetString() == "appsettings.Development.json");
        development.TryGetProperty("CopyToPublishDirectory", out var copy).ShouldBeTrue();
        copy.GetString().ShouldBe("Never");
    }

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Sigyll.slnx")))
            directory = directory.Parent;
        return directory?.FullName ?? throw new InvalidOperationException("Sigyll.slnx was not found above the test output folder.");
    }
}
