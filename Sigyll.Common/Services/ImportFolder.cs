#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Services;

/// <summary>A folder import that was refused, with the reason to show.</summary>
public sealed class ImportFolderException(string message) : Exception(message);

/// <summary>
/// The one folder on the server that folder import may read from, named by the deployment (<c>Import:Folder</c>).
/// Without it folder import is off. An operator names folders inside it; a path that ends up anywhere else, by its
/// spelling or through a link, is refused before anything there is looked at, in the same words whether or not
/// something is there.
/// </summary>
public sealed class ImportFolder
{
    public const string SettingName = "Import:Folder";

    /// <summary>The setting as an environment variable.</summary>
    public const string VariableName = "Import__Folder";

    /// <summary>No import folder: folder import is off.</summary>
    public static readonly ImportFolder Off = new(null);

    // As many links as Linux follows in one path before it gives up.
    private const int MostLinks = 40;

    private readonly string? _problem;

    /// <param name="folder">The setting's value: a full path. Null or empty turns folder import off.</param>
    public ImportFolder(string? folder)
    {
        if (string.IsNullOrWhiteSpace(folder))
            return;

        Folder = folder.Trim();
        if (!Path.IsPathFullyQualified(Folder))
        {
            _problem = $"{SettingName} must be a full path, and \"{Folder}\" is not one here.";
            return;
        }
        Folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Folder));
        if (Folder == Path.GetPathRoot(Folder))
            _problem = $"{SettingName} can't be a whole drive or file system ({Folder}). Name a folder kept for imports.";
    }

    /// <summary>The import folder's full path as the deployment spells it; null when folder import is off.</summary>
    public string? Folder { get; }

    public bool IsOn => Folder != null;

    /// <summary>Why nothing can be imported from the folder at the moment; null when it can be used.</summary>
    public string? Problem() =>
        !IsOn ? $"Folder import is off. It is turned on by setting {SettingName} to a folder on the server that is kept for imports."
        : _problem ?? (Directory.Exists(Folder) ? null
            : $"The import folder {Folder} ({SettingName}) does not exist on this server, or Sigyll may not read it.");

    /// <summary>The full path of what an operator named: a path in the import folder, or empty for the folder itself.</summary>
    /// <exception cref="ImportFolderException">Folder import is off, or the path is not in the import folder.</exception>
    public string Resolve(string? path)
    {
        if (Problem() is { } problem)
            throw new ImportFolderException(problem);

        string full;
        try
        {
            full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.Combine(Folder!, path?.Trim().Trim('"') ?? "")));
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException)
        {
            throw Outside();
        }
        return Contains(full) ? full : throw Outside();
    }

    /// <summary>Whether a full path is in the import folder, and still is once every link in it is followed.</summary>
    public bool Contains(string fullPath)
    {
        try
        {
            // By its spelling first: a path elsewhere, on another machine say, is not so much as looked at.
            var root = RealPath(Folder!);
            return (IsIn(fullPath, Folder!) || IsIn(fullPath, root)) && IsIn(RealPath(fullPath), root);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private ImportFolderException Outside() =>
        new($"That is not in the import folder. Folder import reads only from {Folder}.");

    private static bool IsIn(string path, string folder)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return path.Equals(folder, comparison)
            || path.StartsWith(Path.EndsInDirectorySeparator(folder) ? folder : folder + Path.DirectorySeparatorChar, comparison);
    }

    /// <summary>
    /// The path with every symbolic link and junction in it followed, not only the last. A part that does not exist
    /// is kept as it is.
    /// </summary>
    private static string RealPath(string fullPath)
    {
        var links = 0;
        var current = Path.GetPathRoot(fullPath)!;
        var ahead = new Stack<string>();
        PushParts(ahead, fullPath[current.Length..]);
        while (ahead.TryPop(out var part))
        {
            if (part == ".")
                continue;
            if (part == "..")
            {
                current = Path.GetDirectoryName(current) ?? current;
                continue;
            }

            var next = Path.Combine(current, part);
            if (LinkTarget(next) is not { } target)
            {
                current = next;
                continue;
            }
            if (++links > MostLinks)
                throw new IOException($"Too many links in {fullPath}.");
            if (Path.IsPathRooted(target))
            {
                current = Path.GetPathRoot(Path.GetFullPath(target, current))!;
                target = target[Path.GetPathRoot(target)!.Length..];
            }
            PushParts(ahead, target);
        }
        return current;
    }

    private static void PushParts(Stack<string> ahead, string path)
    {
        foreach (var part in path.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries).Reverse())
            ahead.Push(part);
    }

    private static string? LinkTarget(string path)
    {
        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        if (!attributes.HasFlag(FileAttributes.ReparsePoint))
            return null;

        FileSystemInfo entry = attributes.HasFlag(FileAttributes.Directory) ? new DirectoryInfo(path) : new FileInfo(path);
        // On Windows other things than links carry the mark (a mounted volume, a file kept in a cloud drive) and lead nowhere.
        return entry.LinkTarget
            ?? (OperatingSystem.IsWindows() ? null : throw new IOException($"The link {path} could not be read."));
    }
}
