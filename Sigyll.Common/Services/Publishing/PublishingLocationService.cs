#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Security;

namespace Sigyll.Common.Services.Publishing;

/// <summary>What a publishing location check found.</summary>
/// <param name="Location">The folder or <c>gs://bucket/prefix</c> that was checked, when it could be worked out.</param>
public sealed record PublishingCheckResult(bool Succeeded, string Message, string? Location = null);

/// <summary>Where this deployment may publish, for whoever sets a trust domain's publishing location.</summary>
/// <param name="IsRestricted">False when any folder may be used (Development without configured locations).</param>
/// <param name="AllowedRoots">The folders and <c>gs://bucket/prefix</c> locations a publishing location must be inside.</param>
/// <param name="BucketsOnly">Every allowed location is a bucket, so there is no folder on this server to browse to.</param>
public sealed record PublishingLocations(bool IsRestricted, IReadOnlyList<string> AllowedRoots, bool BucketsOnly);

/// <summary>The folders an operator can pick from at one step of browsing for a publishing location.</summary>
/// <param name="Folder">The folder being looked in; null when the list is the allowed folders themselves.</param>
/// <param name="Parent">
/// What "up" leads to: a folder, an empty string for the list of allowed folders, or null when there is nothing above.
/// </param>
/// <param name="Folders">Full paths of the folders to choose from, in name order.</param>
public sealed record FolderListing(string? Folder, string? Parent, IReadOnlyList<string> Folders);

/// <summary>
/// Helps an operator choose a trust domain's publishing location: says which locations the deployment allows,
/// lists the folders inside them, and tries one out before it is saved.
/// </summary>
public class PublishingLocationService
{
    private readonly IOperatorContext _operator;
    private readonly PublishingPathPolicy _policy;
    private readonly PublishedFiles _files;

    public PublishingLocationService(IOperatorContext operatorContext, PublishingPathPolicy policy, PublishedFiles files)
    {
        _operator = operatorContext;
        _policy = policy;
        _files = files;
    }

    public async Task<PublishingLocations> GetAllowedAsync()
    {
        await _operator.DemandAsync(Permission.View);
        var roots = _policy.AllowedRoots;
        return new PublishingLocations(_policy.IsRestricted, roots,
            roots.Count > 0 && roots.All(PublishingPathPolicy.IsBucket));
    }

    /// <summary>
    /// The folders inside <paramref name="folder"/>, for picking a publishing location. Only folders a publishing
    /// location may be are listed: a folder outside them (or none, or one that is gone) gives the allowed folders
    /// themselves to start from. Where nothing is restricted, the start is <paramref name="startFolder"/>.
    /// </summary>
    public async Task<FolderListing> BrowseAsync(string? folder, string startFolder)
    {
        // Folder names on the server are shown only to whoever may set where a trust domain publishes.
        await _operator.DemandAsync(Permission.Administer);

        var current = _policy.AllowedFolder(folder);
        if (current == null || !Directory.Exists(current))
        {
            if (_policy.IsRestricted)
                return new FolderListing(null, null, [.. _policy.FolderRoots.Where(Directory.Exists)]);
            current = Path.GetFullPath(startFolder);
        }

        return new FolderListing(current, ParentOf(current), Subfolders(current));
    }

    private string? ParentOf(string folder)
    {
        var parent = Directory.GetParent(folder)?.FullName;
        if (parent != null && _policy.AllowedFolder(parent) != null) return parent;
        // Above an allowed folder there is only the list of them, worth showing when there is another to go to.
        return _policy.IsRestricted && _policy.FolderRoots.Count > 1 ? string.Empty : null;
    }

    private static List<string> Subfolders(string folder)
    {
        try
        {
            return [.. Directory.GetDirectories(folder).OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase)];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>
    /// Writes a small file to <paramref name="basePath"/>, sees it is there, and removes it. Never throws for a
    /// location that doesn't work: the result says why.
    /// </summary>
    public async Task<PublishingCheckResult> CheckAsync(string? basePath, CancellationToken ct = default)
    {
        // Setting where a trust domain publishes is a configuration change, and so is writing there to try it.
        await _operator.DemandAsync(Permission.Administer);
        if (string.IsNullOrWhiteSpace(basePath))
            return new PublishingCheckResult(false, "Enter a publishing location to test.");

        try
        {
            var location = await _files.CheckAsync(basePath.Trim(), ct);
            return new PublishingCheckResult(true,
                $"Sigyll wrote a file to {location}, found it there and removed it.", location);
        }
        catch (PublishingPathException ex)
        {
            return new PublishingCheckResult(false, WithAllowedRoots(ex.Message));
        }
    }

    /// <summary>
    /// Why <paramref name="basePath"/> can't be a publishing location here, without writing anything; null when it
    /// is well formed and inside what the deployment allows (or is empty, which means "not published").
    /// </summary>
    public async Task<string?> DescribeProblemAsync(string? basePath)
    {
        await _operator.DemandAsync(Permission.View);
        if (string.IsNullOrWhiteSpace(basePath)) return null;
        try
        {
            if (PublishingPathPolicy.IsBucket(basePath))
                _policy.ResolveBucket(basePath.Trim(), string.Empty, PublishedFiles.CheckFileName);
            else
                _policy.Resolve(basePath.Trim(), string.Empty, PublishedFiles.CheckFileName);
            return null;
        }
        catch (PublishingPathException ex)
        {
            return WithAllowedRoots(ex.Message);
        }
    }

    private string WithAllowedRoots(string message)
    {
        if (!message.Contains("AllowedRoots", StringComparison.Ordinal) && !message.Contains("outside", StringComparison.Ordinal))
            return message;
        var roots = _policy.AllowedRoots;
        return roots.Count == 0
            ? $"{message} This deployment allows no publishing locations (Publishing:AllowedRoots is empty)."
            : $"{message} This deployment allows: {string.Join(", ", roots)}.";
    }
}
