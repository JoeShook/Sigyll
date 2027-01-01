#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.Common.Services.Publishing;

/// <summary>A publishing path that would write outside where Sigyll may write.</summary>
public sealed class PublishingPathException(string message) : Exception(message);

/// <summary>
/// A folder as a trust domain names it, and where that folder really is for this process. A Sigyll in a Linux
/// container reaches a Windows host's <c>C:\certs</c> as a mount such as <c>/publish/0</c>; the trust domain keeps
/// saying <c>C:\certs</c>, so the same database works on the host and in the container.
/// </summary>
public sealed record PublishingFolderMapping(string From, string To);

/// <summary>
/// Where Sigyll may write published certificates and CRLs. A trust domain's publishing location is set by an Admin in
/// the database: a folder, or a Cloud Storage location written <c>gs://bucket/prefix</c>. The folders and buckets it
/// may point into are set by the deployment (<c>Publishing:AllowedRoots</c>), so a database change alone can't make
/// Sigyll write anywhere else. File names are a CA's name, so they must be plain names that stay inside the location.
/// </summary>
public sealed class PublishingPathPolicy
{
    /// <summary>No folder restriction (Development without configured roots, and tests); names are still checked.</summary>
    public static readonly PublishingPathPolicy Unrestricted = new([], requireAllowedRoot: false);

    private const string BucketScheme = "gs://";

    private readonly string[] _roots;
    private readonly BucketLocation[] _bucketRoots;
    private readonly bool _requireAllowedRoot;
    private readonly PublishingFolderMapping[] _folderMap;
    private readonly string? _relativeFolderBase;

    /// <param name="allowedRoots">
    /// Folders and <c>gs://bucket/prefix</c> locations publishing may write into; relative folders resolve against the
    /// current directory.
    /// </param>
    /// <param name="requireAllowedRoot">When true, an empty <paramref name="allowedRoots"/> refuses every folder.</param>
    /// <param name="folderMap">
    /// Folders that are somewhere else for this process (<c>Publishing:FolderMap</c>). Applied to the allowed roots
    /// and to every folder a trust domain names, before anything is checked. The longest match wins.
    /// </param>
    /// <param name="relativeFolderBase">
    /// The folder a relative publishing path is relative to where the folder map's <c>From</c> folders live
    /// (<c>Publishing:FolderMapBase</c>): the host's Sigyll project folder, when this process is a container. A trust
    /// domain saying <c>..\..\certs</c> then names the same host folder in both, and the map can find it.
    /// </param>
    public PublishingPathPolicy(
        IEnumerable<string> allowedRoots, bool requireAllowedRoot, IEnumerable<PublishingFolderMapping>? folderMap = null,
        string? relativeFolderBase = null)
    {
        _relativeFolderBase = string.IsNullOrWhiteSpace(relativeFolderBase) ? null : Normalize(relativeFolderBase);
        _folderMap = (folderMap ?? [])
            .Where(m => !string.IsNullOrWhiteSpace(m.From) && !string.IsNullOrWhiteSpace(m.To))
            .Select(m => new PublishingFolderMapping(Normalize(m.From), m.To.Trim()))
            .OrderByDescending(m => m.From.Length)
            .ToArray();
        var roots = allowedRoots.Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()).ToArray();
        _roots = roots.Where(r => !IsBucket(r)).Select(MapFolder).Select(Path.GetFullPath).ToArray();
        _bucketRoots = roots.Where(IsBucket).Select(ParseBucket).ToArray();
        _requireAllowedRoot = requireAllowedRoot;
    }

    /// <summary>False only for <see cref="Unrestricted"/>: any folder may be used, and <see cref="AllowedRoots"/> is empty.</summary>
    /// <summary>
    /// Where a folder really is for this process: the folder itself, or its place under a mapped folder. Windows
    /// and Linux spellings of the same folder match (<c>C:\certs\lab</c>, <c>c:/certs/lab/</c>).
    /// </summary>
    public string MapFolder(string folder)
    {
        if (_folderMap.Length == 0 || IsBucket(folder)) return folder;

        var normalized = Normalize(folder);
        if (_relativeFolderBase != null && !IsRooted(normalized))
            normalized = $"{_relativeFolderBase}/{normalized}";
        normalized = Collapse(normalized);
        foreach (var mapping in _folderMap)
        {
            if (normalized.Equals(mapping.From, StringComparison.OrdinalIgnoreCase))
                return mapping.To;
            if (normalized.StartsWith(mapping.From + "/", StringComparison.OrdinalIgnoreCase))
                return Path.Combine([mapping.To, .. normalized[(mapping.From.Length + 1)..].Split('/')]);
        }

        return folder;
    }

    private static string Normalize(string folder) => Collapse(folder.Trim().Replace('\\', '/').TrimEnd('/'));

    /// <summary>Rooted the Windows way (<c>C:/x</c>, <c>//server/share</c>) or the Linux way (<c>/x</c>).</summary>
    private static bool IsRooted(string normalized) =>
        normalized.StartsWith('/') || (normalized.Length >= 2 && char.IsAsciiLetter(normalized[0]) && normalized[1] == ':');

    /// <summary>Takes "." and ".." out of a path whose separators are all '/'. ".." stops at the root, as Windows does.</summary>
    private static string Collapse(string normalized)
    {
        if (!normalized.Contains("./") && !normalized.EndsWith("/.") && !normalized.EndsWith("/..") && normalized is not ("." or ".."))
            return normalized;

        var parts = normalized.Split('/');
        var rooted = IsRooted(normalized);
        // What ".." may not remove: the drive ("C:") or the empty piece before a leading '/'.
        var fixedParts = rooted ? 1 : 0;
        var kept = new List<string>();
        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (i < fixedParts) { kept.Add(part); continue; }
            if (part is "" or ".") continue;
            if (part == "..")
            {
                if (kept.Count > fixedParts && kept[^1] != "..") kept.RemoveAt(kept.Count - 1);
                else if (!rooted) kept.Add(part);
                continue;
            }
            kept.Add(part);
        }

        return string.Join('/', kept);
    }

    public bool IsRestricted => _requireAllowedRoot || _roots.Length > 0 || _bucketRoots.Length > 0;

    public IReadOnlyList<string> AllowedRoots => [.. _roots, .. _bucketRoots.Select(b => b.ToString())];

    /// <summary>The allowed locations that are folders on this server, as full paths.</summary>
    public IReadOnlyList<string> FolderRoots => _roots;

    /// <summary>
    /// The full path of <paramref name="folder"/> when it is one a publishing location may be (inside an allowed
    /// folder, or anywhere when nothing is restricted); null when it is not, or is not a folder path at all.
    /// </summary>
    public string? AllowedFolder(string? folder)
    {
        if (string.IsNullOrWhiteSpace(folder) || IsBucket(folder)) return null;
        string full;
        try
        {
            full = Path.GetFullPath(MapFolder(folder.Trim()));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        return !IsRestricted || _roots.Any(root => IsUnder(full, root)) ? full : null;
    }

    /// <summary>True when a publishing location names a Cloud Storage bucket (<c>gs://bucket/prefix</c>), not a folder.</summary>
    public static bool IsBucket(string? basePath) =>
        basePath != null && basePath.TrimStart().StartsWith(BucketScheme, StringComparison.OrdinalIgnoreCase);

    /// <summary>The full path of <paramref name="fileName"/> in <paramref name="folder"/> under the publishing base.</summary>
    /// <exception cref="PublishingPathException">The name isn't a plain file name, or the path is outside the allowed folders.</exception>
    public string Resolve(string basePath, string folder, string fileName)
    {
        if (!IsPlainFileName(fileName))
            throw new PublishingPathException(
                $"'{fileName}' can't be published: a published file name can't contain path characters or '..'.");

        if (!IsPlainFolder(folder))
            throw new PublishingPathException($"'{folder}' can't be published to: a folder can't contain '..' or path characters.");

        var baseFull = Path.GetFullPath(MapFolder(basePath));
        if ((_roots.Length > 0 || _bucketRoots.Length > 0 || _requireAllowedRoot) && !_roots.Any(root => IsUnder(baseFull, root)))
            throw new PublishingPathException(
                $"Publishing folder '{baseFull}' is outside Publishing:AllowedRoots.");

        var full = Path.GetFullPath(Path.Combine(baseFull, folder, fileName));
        if (!IsUnder(full, baseFull))
            throw new PublishingPathException($"'{full}' is outside the publishing folder '{baseFull}'.");
        return full;
    }

    /// <summary>The bucket and object for <paramref name="fileName"/> in <paramref name="folder"/> under a <c>gs://</c> base.</summary>
    /// <exception cref="PublishingPathException">The base or the name is malformed, or the location is outside the allowed ones.</exception>
    public BucketLocation ResolveBucket(string basePath, string folder, string fileName)
    {
        if (!IsPlainFileName(fileName))
            throw new PublishingPathException(
                $"'{fileName}' can't be published: a published file name can't contain path characters or '..'.");

        if (!IsPlainFolder(folder))
            throw new PublishingPathException($"'{folder}' can't be published to: a folder can't contain '..' or path characters.");

        var location = ParseBucket(basePath);
        if ((_roots.Length > 0 || _bucketRoots.Length > 0 || _requireAllowedRoot)
            && !_bucketRoots.Any(root => IsUnder(location, root)))
            throw new PublishingPathException(
                $"Publishing location '{location}' is outside Publishing:AllowedRoots.");

        var prefix = location.ObjectName.Length == 0 ? "" : location.ObjectName + "/";
        return new BucketLocation(location.Bucket, folder.Length == 0 ? $"{prefix}{fileName}" : $"{prefix}{folder}/{fileName}");
    }

    private static BucketLocation ParseBucket(string basePath)
    {
        var rest = basePath.Trim()[BucketScheme.Length..];
        var slash = rest.IndexOf('/');
        var bucket = slash < 0 ? rest : rest[..slash];
        var prefix = slash < 0 ? "" : rest[(slash + 1)..].Trim('/');

        // Bucket names are lowercase letters, digits, '-', '_' and '.', 3 or more characters.
        if (bucket.Length < 3 || bucket.Any(c => !(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_' or '.')))
            throw new PublishingPathException($"'{basePath}' doesn't name a Cloud Storage bucket (gs://bucket/prefix).");

        var segments = prefix.Length == 0 ? [] : prefix.Split('/');
        if (segments.Any(seg => seg.Length == 0 || seg is "." or ".." || seg.Contains('\\') || seg.Any(char.IsControl)))
            throw new PublishingPathException($"'{basePath}' has a path Sigyll won't publish to.");

        return new BucketLocation(bucket, prefix);
    }

    private static bool IsUnder(BucketLocation location, BucketLocation root) =>
        location.Bucket == root.Bucket
        && (root.ObjectName.Length == 0
            || location.ObjectName == root.ObjectName
            || location.ObjectName.StartsWith(root.ObjectName + "/", StringComparison.Ordinal));

    /// <summary>No folder at all, or folders separated by '/', each a plain name.</summary>
    private static bool IsPlainFolder(string folder) =>
        folder.Length == 0 || folder.Split('/').All(IsPlainFileName);

    private static bool IsPlainFileName(string name) =>
        !string.IsNullOrWhiteSpace(name)
        && name.Trim() is not ("." or "..")
        && !name.Contains("..")
        && name.IndexOfAny(['/', '\\', ':']) < 0
        && name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0;

    private static bool IsUnder(string path, string root)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var rootWithSeparator = Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar;
        return path.Equals(root.TrimEnd(Path.DirectorySeparatorChar), comparison)
            || path.StartsWith(rootWithSeparator, comparison);
    }
}

/// <summary>An object in a Cloud Storage bucket; an empty <paramref name="ObjectName"/> is the bucket itself.</summary>
public readonly record struct BucketLocation(string Bucket, string ObjectName)
{
    public override string ToString() => ObjectName.Length == 0 ? $"gs://{Bucket}" : $"gs://{Bucket}/{ObjectName}";
}
