#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Configuration;

namespace Sigyll.AppHost;

/// <summary>
/// What Sigyll in a container needs from the developer's machine, which a project run has without asking: its
/// Development settings, its user secrets, the folders its trust domains publish to, and the folder it imports from.
/// </summary>
internal static class ContainerDevSettings
{
    /// <summary>The UserSecretsId in Sigyll.csproj.</summary>
    private const string SigyllUserSecretsId = "sigil-ca-dev";

    /// <summary>The home of the image's unprivileged "app" user.</summary>
    private const string ContainerHome = "/home/app";

    public static void Apply(
        IResourceBuilder<ContainerResource> sigyll, IConfiguration configuration, string sigyllProjectFolder)
    {
        // The image is the one that ships, so appsettings.Development.json is not in it.
        sigyll.WithBindMount(Path.Combine(sigyllProjectFolder, "appsettings.Development.json"),
            "/app/appsettings.Development.json", isReadOnly: true);

        // The same secrets.json a project run reads, read-only, where .NET looks for it on Linux.
        if (Directory.Exists(UserSecretsFolder()))
        {
            sigyll.WithBindMount(UserSecretsFolder(),
                $"{ContainerHome}/.microsoft/usersecrets/{SigyllUserSecretsId}", isReadOnly: true);
        }

        // Sigyll:PublishFolders lists host folders trust domains publish to (appsettings.json or user secrets).
        // Each is mounted, and Sigyll is told that the host's spelling of the folder is that mount, so a trust
        // domain's publishing path stays as it is in the database.
        var folders = configuration.GetSection("Sigyll:PublishFolders").Get<string[]>() ?? [];

        // A trust domain may name its folder relative to where Sigyll runs, which for a project is the Sigyll
        // project folder. The container is told that folder, so "..\..\certs" means the same place in both.
        sigyll.WithEnvironment("Publishing__FolderMapBase", sigyllProjectFolder);
        var index = 0;
        foreach (var folder in folders.Where(f => !string.IsNullOrWhiteSpace(f)).Select(f => f.Trim()))
        {
            var mount = $"/publish/{index}";
            Directory.CreateDirectory(folder);
            sigyll.WithBindMount(folder, mount)
                .WithEnvironment($"Publishing__FolderMap__{index}__From", folder)
                .WithEnvironment($"Publishing__FolderMap__{index}__To", mount);
            index++;
        }

        if (ImportFolder(configuration) is { } importFolder)
        {
            sigyll.WithBindMount(importFolder, "/import", isReadOnly: true)
                .WithEnvironment("Import__Folder", "/import");
        }
    }

    /// <summary>
    /// Sigyll:ImportFolder, the one folder on this machine that folder import may read (appsettings.json or user
    /// secrets); null when none is set, and folder import is then off unless Sigyll's own settings turn it on.
    /// </summary>
    public static string? ImportFolder(IConfiguration configuration)
    {
        if (configuration["Sigyll:ImportFolder"]?.Trim() is not { Length: > 0 } folder)
            return null;
        // Not made here: a mistyped folder would come up empty instead of being noticed.
        if (!Path.IsPathFullyQualified(folder) || !Directory.Exists(folder))
            throw new InvalidOperationException($"Sigyll:ImportFolder is \"{folder}\", which is not the full path of a folder on this machine.");
        return folder;
    }

    private static string UserSecretsFolder() => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Microsoft", "UserSecrets", SigyllUserSecretsId)
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".microsoft", "usersecrets", SigyllUserSecretsId);
}
