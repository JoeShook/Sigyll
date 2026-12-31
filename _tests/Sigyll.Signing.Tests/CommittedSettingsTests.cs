#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;

namespace Sigyll.Signing.Tests;

/// <summary>What the settings files in the repository hold.</summary>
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

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Sigyll.slnx")))
            directory = directory.Parent;
        return directory?.FullName ?? throw new InvalidOperationException("Sigyll.slnx was not found above the test output folder.");
    }
}
