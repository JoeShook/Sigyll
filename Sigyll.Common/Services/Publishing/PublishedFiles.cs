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

/// <summary>Writes published files to Cloud Storage buckets.</summary>
public interface IBucketStore
{
    Task<bool> ExistsAsync(BucketLocation location, CancellationToken ct = default);

    Task WriteAsync(BucketLocation location, byte[] bytes, string contentType, string cacheControl,
        CancellationToken ct = default);

    Task DeleteAsync(BucketLocation location, CancellationToken ct = default);

    /// <summary>The object's bytes, or null when there is no such object.</summary>
    Task<byte[]?> ReadAsync(BucketLocation location, CancellationToken ct = default);

    /// <summary>Why a call to this store failed, in words an operator can act on.</summary>
    string Explain(Exception failure, BucketLocation location) => failure.Message;
}

/// <summary>
/// Writes CA certificates and CRLs where a trust domain publishes them: a folder, or a Cloud Storage bucket when the
/// location is written <c>gs://bucket/prefix</c>. Every location goes through the <see cref="PublishingPathPolicy"/>
/// first.
/// </summary>
public sealed class PublishedFiles
{
    // A relying party should see a new CRL soon after a revocation; a CA certificate under one name rarely changes.
    private const string CrlCacheControl = "public, max-age=300";
    private const string CertificateCacheControl = "public, max-age=3600";

    private readonly PublishingPathPolicy _policy;
    private readonly IBucketStore? _buckets;

    public PublishedFiles(PublishingPathPolicy policy, IBucketStore? buckets = null)
    {
        _policy = policy;
        _buckets = buckets;
    }

    /// <summary>Folders only, any folder: what tests and callers without a deployment policy get.</summary>
    public static PublishedFiles Unrestricted { get; } = new(PublishingPathPolicy.Unrestricted);

    /// <summary>Writes the file, replacing one already there, and returns where it went.</summary>
    /// <exception cref="PublishingPathException">The location is malformed, not allowed, or a bucket this deployment can't reach.</exception>
    public async Task<string> WriteAsync(string basePath, string folder, string fileName, byte[] bytes,
        CancellationToken ct = default)
    {
        if (PublishingPathPolicy.IsBucket(basePath))
        {
            var location = _policy.ResolveBucket(basePath, folder, fileName);
            var isCrl = fileName.EndsWith(".crl", StringComparison.OrdinalIgnoreCase);
            await Buckets(basePath).WriteAsync(location, bytes,
                isCrl ? "application/pkix-crl" : "application/pkix-cert",
                isCrl ? CrlCacheControl : CertificateCacheControl, ct);
            return location.ToString();
        }

        var path = _policy.Resolve(basePath, folder, fileName);
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        // Write beside the file and move it into place, so a reader never sees half a file.
        var tempPath = path + ".tmp";
        await File.WriteAllBytesAsync(tempPath, bytes, ct);
        File.Move(tempPath, path, overwrite: true);
        return path;
    }

    /// <exception cref="PublishingPathException">As for <see cref="WriteAsync"/>.</exception>
    public async Task<bool> ExistsAsync(string basePath, string folder, string fileName, CancellationToken ct = default)
    {
        if (PublishingPathPolicy.IsBucket(basePath))
            return await Buckets(basePath).ExistsAsync(_policy.ResolveBucket(basePath, folder, fileName), ct);

        return File.Exists(_policy.Resolve(basePath, folder, fileName));
    }

    /// <summary>The file as it is published now, or null when nothing is published under that name.</summary>
    /// <exception cref="PublishingPathException">As for <see cref="WriteAsync"/>.</exception>
    public async Task<byte[]?> ReadAsync(string basePath, string folder, string fileName, CancellationToken ct = default)
    {
        if (PublishingPathPolicy.IsBucket(basePath))
            return await Buckets(basePath).ReadAsync(_policy.ResolveBucket(basePath, folder, fileName), ct);

        var path = _policy.Resolve(basePath, folder, fileName);
        return File.Exists(path) ? await File.ReadAllBytesAsync(path, ct) : null;
    }

    /// <summary>The file <see cref="CheckAsync"/> writes and removes.</summary>
    public const string CheckFileName = "sigyll-publishing-check.txt";

    /// <summary>
    /// Proves Sigyll can publish to <paramref name="basePath"/> by writing a small file there, seeing it is there,
    /// and removing it. Returns the location that was checked.
    /// </summary>
    /// <exception cref="PublishingPathException">The location is malformed, not allowed, or could not be written; the message says which.</exception>
    public async Task<string> CheckAsync(string basePath, CancellationToken ct = default)
    {
        var bytes = "Written by Sigyll to check that it can publish here. Safe to delete."u8.ToArray();
        if (PublishingPathPolicy.IsBucket(basePath))
        {
            var location = _policy.ResolveBucket(basePath, string.Empty, CheckFileName);
            var store = Buckets(basePath);
            var step = "write to";
            try
            {
                await store.WriteAsync(location, bytes, "text/plain", "no-store", ct);
                step = "read back from";
                if (!await store.ExistsAsync(location, ct))
                    throw new PublishingPathException($"A file written to {location} could not be found there afterwards.");
                step = "remove its check file from";
                await store.DeleteAsync(location, ct);
            }
            catch (Exception ex) when (ex is not (PublishingPathException or OperationCanceledException))
            {
                throw new PublishingPathException($"Sigyll could not {step} {location}: {store.Explain(ex, location)}");
            }
            return location.ToString()[..^(CheckFileName.Length + 1)];
        }

        var path = _policy.Resolve(basePath, string.Empty, CheckFileName);
        var directory = Path.GetDirectoryName(path)!;
        try
        {
            Directory.CreateDirectory(directory);
            await File.WriteAllBytesAsync(path, bytes, ct);
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new PublishingPathException($"Sigyll could not write to the folder '{directory}': {ex.Message}");
        }
        return directory;
    }

    private IBucketStore Buckets(string basePath) =>
        _buckets ?? throw new PublishingPathException(
            $"'{basePath}' is a Cloud Storage location, and this deployment has no Cloud Storage publishing.");
}
